# Sluice Security Threat Model

This document defines the trust boundaries, attack surfaces, and source-verified security mitigations across the Sluice data plane (`sluice-proxy`), control plane (`sluiced` / `sluice-ctrl`), shared contracts (`sluice-proto`), host/guest identity & kernel telemetry layer (`sluice-sys`, `sluice-hostd`, `sluice-guestd`, `infra/ebpf`), CI/container supply chain (`.github/workflows`, `infra/`), and operator web workbench (`web/`).

An independent, source-first security review across all five trust boundaries verified all 14 hardening controls (`SEC-01`–`SEC-14`) at **97/100** (0 Critical, 0 High, 0 Medium; 3 Low operational notes documented in [Section 4](#4-operational-trade-offs--residual-notes), two of which—`pipefail` secret-scan draining and anchored `attach_rst_obs.sh` path validation—have since been tightened on `main`).

---

## 1. Security Posture & Memory-Safety Boundary

- **Compile-time unsafe isolation (`9/10` crates):** Nine of the ten workspace crates enforce `#![forbid(unsafe_code)]` at crate root (`sluice-proto`, `sluice-proxy`, `sluice-ctrl`, `sluice-cli`, `sluice-guestd`, `sluice-hostd`, `sluice-demo-app`, `sluice-bench`, and `sluice-model`).
- **Audited FFI boundary (`1/10` crates):** Only `crates/sluice-sys` performs `unsafe` Linux kernel/POSIX FFI (`/dev/virtax-control` ABI v2 ioctls, `SYS_bpf` `VIRTAX_DROPS` discovery, `libc::getpwnam_r`/`getpwuid_r`/`getgrnam_r`/`geteuid`). Workspace lints (`Cargo.toml`) enforce `unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`, and `clippy::missing_safety_doc = "deny"`, backed by compile-time `const _: ()` ABI layout assertions and `OwnedFd` resource guards.
- **Permissive license & upstream boundary:** Sluice runs on stock, unmodified `boxd-sh/virtax` `v0.1.20` (`Apache-2.0` protos, `MIT` kernel ABI/drop-reason layout constants, `Apache-2.0` non-GPL passive eBPF TCX observer). No Virtax core or GPL kernel code is copied or patched.

---

## 2. Trust Boundaries & Attack Surface Map (`TB-1`–`TB-5`)

| Boundary | Lower-Trust Principal | Entry Surface | Protected Assets | Primary Controls |
|---|---|---|---|---|
| **TB-1** | Untrusted external client | `sluice-proxy` listeners (`serve_tcp`, `serve_tls`: HTTP/1.1, `h2c`, TLS ALPN `h2`, gRPC, SSE, WebSocket) | Ingress availability, routing integrity, canary rollout stability, upstream framing isolation | `SEC-01`, `SEC-02`, `SEC-03`, `SEC-04` |
| **TB-2** | Network or local API caller | `sluiced` REST/SSE API (`SLUICE_API_LISTEN`: `:9480`, `/metrics`, `/v1/stream`, `/v1/cutover-batch`, `/v1/services/*`) | Control-plane authority, VM/Point lifecycle, SQLite WAL state, daemon memory/CPU | `SEC-05`, `SEC-06`, `SEC-07` |
| **TB-3** | Compromised guest microVM | Virtax eBPF egress filter (`--egress=none`/`Rules`), `sluice-hostd` (`:7490` `POST /v1/ready`), `sluice-guestd` UDS | Host/internet network isolation, peer-IP VM identity (`Hosted/WhoIs`), co-tenant beacon availability | `SEC-08`, `SEC-10` |
| **TB-4** | Unprivileged local host process / anomalous kernel state | `UdsBeaconServer` (`/run/sluice/beacons.sock`), `LoopbackBeaconServer`, `/dev/virtax-control`, `SYS_bpf`, `sluice-ebpf` | Readiness promotion integrity, host kernel memory/FD bounds, `bpffs` integrity | `SEC-09`, `SEC-10`, `SEC-11` |
| **TB-5** | External CI artifact, container registry, or untrusted JSON bundle | `.github/workflows/*.yml`, `infra/*.sh`, `infra/docker/Dockerfile.*`, `web/` operator workbench | Build/runner integrity, operator credentials, browser runtime stability | `SEC-12`, `SEC-13`, `SEC-14` |

---

## 3. Verified Mitigations (`SEC-01`–`SEC-14`)

### 3.1 TB-1 — L7 / HTTP/2 / gRPC / WebSocket Data Plane (`sluice-proxy`)

#### `SEC-01` — Data-Plane Exhaustion, H2 Rapid-Reset & Accept-Loop Survival
- **Threat:** Slowloris/0-byte connections, HTTP/2 stream/header floods (CVE-2023-44487 rapid-reset), unbounded WebSocket tunnels, blackholed upstreams, or transient `accept()` errors (`EMFILE`/`ENFILE`/`ECONNABORTED`) halting ingress.
- **Mitigation:**
  - **Connection & handshake caps:** `ProxyServerConfig` enforces `DEFAULT_MAX_CONNECTIONS = 4096` (`Semaphore`), `5s` `h2c` preface timeout, `10s` TLS handshake timeout, and HTTP/1.1 `TokioTimer` with `10s` `header_read_timeout` and `100` `max_headers` (`crates/sluice-proxy/src/server.rs:36-73, 520-705`).
  - **Non-breaking accept loops:** `accept_error_backoff` (`crates/sluice-proxy/src/server.rs:77-86`) retries peer-abort errors immediately and applies `50ms` backoff on FD-exhaustion errors, preventing permanent listener death.
  - **Hardened HTTP/2 limits:** `H2ServerLimits` (`crates/sluice-proxy/src/h2_drain.rs:19-40, 156-205`) bounds `h2::server::Builder` to `256` concurrent streams (plus a per-connection stream semaphore), `64 KiB` header list, `16 KiB` max frame size, `64` concurrent reset streams over a `10s` window, `20` pending-accept reset streams, and a `10s` handshake timeout.
  - **Upstream & WebSocket bounds:** `UpstreamPool` enforces a `30s` `DEFAULT_UPSTREAM_RESPONSE_HEADER_TIMEOUT` returning `504 Gateway Timeout` (`crates/sluice-proxy/src/upstream.rs:26, 168, 287, 361`). WebSockets are capped by `ws_semaphore` (`DEFAULT_MAX_ACTIVE_WS = 1024`, returning `503 Retry-After: 1` when saturated and releasing permits on non-101/error) and reaped via `ActivityIo` after `DEFAULT_WS_IDLE_TIMEOUT = 300s` (`crates/sluice-proxy/src/proxy.rs:37-39, 128-184, 662-785`).

#### `SEC-02` — Client-Cancel SLO Isolation & Fail-Closed `ExactRevisionPolicy`
- **Threat:** Unauthenticated clients sabotaging canary deployments by opening and immediately resetting streams to trip the 10-second SLO auto-rollback breaker, or forcing 100% of traffic onto a canary via spoofed sticky revision headers.
- **Mitigation:**
  - **Client disconnect isolation:** Client-initiated pre-header aborts (HTTP/1.1 future drop; HTTP/2 `poll_reset` at `crates/sluice-proxy/src/server.rs:343, 367, 386`) and mid-body cancellations (`crates/sluice-proxy/src/proxy.rs:626-639, 842-855`) are excluded from canary SLO failure counts unless `outcome.stream_error` or `outcome.status_code >= 500` occurred. Genuine upstream 5xx responses, gRPC non-zero status codes, stream resets, and upstream `504` timeouts continue to trip automatic rollback.
  - **Authenticated exact-revision overrides:** `ExactRevisionPolicy` (`crates/sluice-proxy/src/routing.rs:16-94, 427-432`) defaults fail-closed to `Disabled`. When enabled as `HmacSha256`, it requires a `>= 32`-byte secret, binds tokens to `sluice-exact-rev:v1:<service>:<revision>`, and verifies MACs in constant time (`crates/sluice-proxy/src/crypto.rs:119-125`).

#### `SEC-03` — Path Canonicalization, `:authority`/`Host` Parity, Hop-by-Hop Protection & Strict WebSocket Upgrade
- **Threat:** Path-prefix routing bypasses (`/public/../admin`, `//admin`, `%2e%2e`, `%2f`, `%5c`), HTTP/2 `:authority` vs `Host` smuggling, arbitrary header deletion via `Connection:`, or non-WebSocket `Upgrade` tunneling.
- **Mitigation:**
  - **Single-pass path validation:** `validate_and_normalize_path` (`crates/sluice-proxy/src/routing.rs:694-874`) and `validate_and_canonicalize_request` (`crates/sluice-proxy/src/proxy.rs:938-986`) reject `//`, `\`, `%2f`, `%5c`, control/non-ASCII bytes, malformed `%XX`, and `.`/`..`/`..;`/`. ;` segments after decoding RFC 3986 unreserved bytes, canonicalizing `parts.uri` before both routing and upstream forwarding.
  - **Authority parity:** `validate_request_host_and_authority` (`crates/sluice-proxy/src/routing.rs:891-932`) and `extract_request_host` (`crates/sluice-proxy/src/routing.rs:974-995`) reject duplicate `Host` headers and case-insensitive mismatches between HTTP/2 `:authority` and `Host` with `400 Bad Request` (RFC 9112 §3.2 / RFC 9113 §8.3.1).
  - **Protected end-to-end headers:** `is_protected_end_to_end_header` and `strip_hop_by_hop_headers` (`crates/sluice-proxy/src/proxy.rs:1142-1210`) prevent client `Connection:` headers from stripping `Content-Length`, `Host`, `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `Origin`, `Forwarded`, `TE`, `X-Forwarded-*`, `X-Auth-*`, `X-Sluice-*`, or `X-Real-IP`.
  - **Strict RFC 6455 WebSocket validation:** `validate_websocket_upgrade_request` and `validate_websocket_upgrade_response` (`crates/sluice-proxy/src/proxy.rs:1037-1071`) restrict upgrades strictly to HTTP/1.1 `GET` requests with `Connection: Upgrade`, single `Upgrade: websocket`, `Sec-WebSocket-Version: 13`, valid 16-byte Base64 `Sec-WebSocket-Key`, and exact SHA-1/Base64 `Sec-WebSocket-Accept` verification on `101 Switching Protocols`.

#### `SEC-04` — Workspace-Wide `#![forbid(unsafe_code)]` Coverage (`9/10` Crates)
- **Threat:** Accidental introduction of memory-unsafe parsing or pointer manipulation in internet-facing protocol/proxy/control crates.
- **Mitigation:** `#![forbid(unsafe_code)]` is enforced at line 1 of `crates/sluice-proxy/src/lib.rs`, `crates/sluice-proto/src/lib.rs`, and all 7 other non-FFI crates (`sluice-ctrl`, `sluice-cli`, `sluice-guestd`, `sluice-hostd`, `sluice-demo-app`, `sluice-bench`, `sluice-model`).

---

### 3.2 TB-2 — Control Plane & Operator API (`sluice-ctrl`, `sluice-proto`)

#### `SEC-05` — Top-Level Router Auth Before Body Extraction, Payload Caps & Stream/API Semaphores
- **Threat:** Pre-authentication JSON deserialization DoS, schema-validation error oracles (`400`/`422` before `401`), or unbounded SSE/API connection exhaustion.
- **Mitigation:**
  - **Router middleware order:** `build_router_with_origins` (`crates/sluice-ctrl/src/api.rs:198-267`) stacks `CorsLayer` (outermost, loopback-only by default via `is_loopback_origin`, serving `OPTIONS` preflight cleanly) -> `require_auth_middleware` (`401 Unauthorized` before reading bodies or invoking Axum extractors) -> `DefaultBodyLimit::max(256 KiB)` across all 16 routes.
  - **Resource semaphores & listener limits:** Concurrency semaphores bound `/metrics` (`8`), `/v1/cutover-batch` (`4`), and `/v1/stream` SSE (`64`, permit held inside `stream::unfold` for stream lifetime) returning `429 Too Many Requests` with `Retry-After: 1` (`crates/sluice-ctrl/src/api.rs:36-43, 270-324, 513-566`). `start_api_server_with_config` (`crates/sluice-ctrl/src/api.rs:619-708`) enforces `256` max connections, `10s` HTTP/1.1 header-read timeout, `100` max headers, and `50ms` accept-error backoff.

#### `SEC-06` — Bounded `ServiceSpec` Schema & Pre-Allocation Replica Caps
- **Threat:** Oversized integer fields (`replicas`, `disk_bank_size`, `max_held_requests`) causing OOM aborts in `Vec::with_capacity`, or malformed service names injecting control characters/path separators into labels and metrics.
- **Mitigation:**
  - `ServiceSpec::validate()` (`crates/sluice-proto/src/types.rs:10-14, 102-112, 250-300`) strictly validates `name` (`1..=63` ASCII matching `^[a-zA-Z0-9][a-zA-Z0-9._-]*$`), `max_replicas <= 256`, `disk_bank_size <= 32`, `max_held_requests <= 10_000`, `max_concurrent_forks <= 32`, `max_retained_points` in `1..=3`, and finite `max_5xx_ratio` in `[0.0, 1.0]`.
  - `Orchestrator` (`crates/sluice-ctrl/src/orchestrator.rs:2101-2108, 2320-2328, 2428-2434, 2939-2945`) and `DiskBank::validate_replenish_args` (`crates/sluice-ctrl/src/points.rs:916-938`) verify `1 <= replicas <= spec.scale.max_replicas` and `target_size <= 32` strictly before allocating vectors or invoking backend RPCs.

#### `SEC-07` — Constant-Time Token Verification & Loopback-Only Unauthenticated Guard
- **Threat:** Timing side channels against operator Bearer tokens, or accidental exposure of an unauthenticated control plane on non-loopback interfaces.
- **Mitigation:**
  - `constant_time_eq` (`crates/sluice-ctrl/src/api.rs:117-123`) hashes both supplied and expected Bearer tokens with `Sha256::digest` (eliminating length timing oracles) and compares fixed 32-byte digests with `subtle::ConstantTimeEq::ct_eq`.
  - `validate_startup_security` (`crates/sluice-ctrl/src/main.rs:124-157`) fails closed on missing `--api-token` / `SLUICE_API_TOKEN` unless `--allow-unauthenticated` is explicitly passed, and **refuses `--allow-unauthenticated` whenever `--api-listen` is non-loopback**.

---

### 3.3 TB-3 & TB-4 — Zero-Trust Egress, Readiness Beacons & Kernel Telemetry

#### `SEC-08` — Fail-Closed Virtax eBPF Egress Encoding & Strict Rule Validation
- **Threat:** Empty `EgressPolicy::Rules([])` being serialized as Virtax `Egress::Rules([])` (which Virtax eBPF treats as default-ALLOW), or malformed/unknown protocol strings silently widening allow rules to all IP protocols.
- **Mitigation:**
  - `try_to_virtax_egress` and `to_virtax_egress` (`crates/sluice-ctrl/src/backend.rs:462-558`) map both `EgressPolicy::None` and empty `EgressPolicy::Rules([])` to fail-closed `Egress::Everything(false)`, reject invalid CIDRs, invalid port ranges, and any protocol outside `"" | "any" | "tcp" | "udp" | "icmp"`, and fail closed to `Everything(false)` on any unexpected error.
  - Identical strict validation is enforced in `ServiceSpec::validate()` (`crates/sluice-proto/src/types.rs:115-141, 300-322`) and the web workbench validator (`web/src/lib/specValidator.ts:49, 99, 253-328`).

#### `SEC-09` — Pure-Rust `getrandom` OS CSPRNG, Future-Skew Replay Cache & Loopback-Only HMAC Beacons
- **Threat:** Predictable beacon nonces, replay attacks exploiting future clock-skew eviction windows (`frame.timestamp_ms > now_ms`), weak HMAC keys, or accidental non-loopback exposure of loopback HMAC beacons.
- **Mitigation:**
  - **OS CSPRNG nonces:** `generate_nonce` (`crates/sluice-sys/src/beacon.rs:41-47`) draws 128-bit nonces directly from the OS CSPRNG via pure-Rust `getrandom::getrandom` (compatible with static musl builds of `sluice-hostd`).
  - **Key & replay-window rigor:** `HmacBeaconAuth::new` requires `>= 32`-byte secrets (`MIN_HMAC_SECRET_BYTES = 32`, `crates/sluice-sys/src/beacon.rs:23, 429-437`). `HmacBeaconAuth::verify` (`crates/sluice-sys/src/beacon.rs:467-504`) validates the HMAC-SHA256 signature *before* mutating the bounded min-heap `ReplayCache` (`MAX_REPLAY_CACHE_ENTRIES = 16_384`), retaining each nonce until `max(frame.timestamp_ms + max_skew_ms + 1_000, now_ms + 60_000)`—closing the future-skew replay window completely.
  - **Loopback bind enforcement:** `LoopbackBeaconServer::bind_with_limits` (`crates/sluice-sys/src/beacon.rs:536-546`), `Orchestrator::start_loopback_beacon_listener` (`crates/sluice-ctrl/src/orchestrator.rs:799-810`), and `sluiced` (`crates/sluice-ctrl/src/main.rs:141-154`) all refuse non-loopback `--beacon-loopback` addresses.

#### `SEC-10` — `0o660` UDS `SO_PEERCRED`, Per-IP `hostd` Isolation & `guestd` Bounds
- **Threat:** Local unprivileged users connecting to a world-writable UDS socket to stall Tokio workers via blocking `getpwnam_r`, or a single compromised guest microVM exhausting `sluice-hostd` connections to starve co-resident VMs.
- **Mitigation:**
  - **Hardened UDS (`0o660` + `SO_PEERCRED`):** `UdsBeaconServer::bind_with_options` (`crates/sluice-sys/src/beacon.rs:736-905`) defaults to `0o660`, refuses any mode with world bits (`(mode & 0o007) != 0`), refuses parent directories not owned by EUID/`root` or having `o+w`, applies group ownership via `SLUICE_BEACON_GROUP` (or single peer GID), and verifies caller kernel credentials (`SO_PEERCRED`) via `PeerUidPolicy::verify_async`, which rate-limits NSS refreshes (`5s` cooldown) and offloads `getpwnam_r` to `spawn_blocking` (`crates/sluice-sys/src/beacon.rs:195-263, 920-935`).
  - **Per-guest isolation in `sluice-hostd`:** `serve_listener_with_limits` (`crates/sluice-hostd/src/lib.rs:857-960`) enforces `PerIpLimiter` (`4` concurrent connections per peer IP), a global `Semaphore(64)`, HTTP/1.1 `.keep_alive(false)`, `header_read_timeout`, and `50ms` accept-error backoff. Peer IP identity is bound authoritatively via `virtax.cluster.Hosted/WhoIs`, returning `403 Forbidden` on spoofed `claimed_machine`.
  - **Guest UDS & response bounds in `sluice-guestd`:** `serve_unix` sets `0o600` on the guest UDS immediately after bind (`crates/sluice-guestd/src/lib.rs:734-744`), and beacon HTTP responses are bounded with `Limited::new(..., 64 KiB)` (`crates/sluice-guestd/src/lib.rs:341-351`).

#### `SEC-11` — Kernel ABI Pagination Bounds & `BPF_FS_MAGIC` eBPF Detach Guard
- **Threat:** Runaway `/dev/virtax-control` `IOCTL_REGIONS` pagination exhausting memory, or a misconfigured `--pin-dir` passed to root-executed `sluice-ebpf detach` unlinking arbitrary host files.
- **Mitigation:**
  - `collect_region_pages` (`crates/sluice-sys/src/abi.rs:308-334`) caps pagination at `MAX_REGION_PAGES = 1024` and clamps `got = raw_count.min(256)`.
  - `cmd_detach` (`infra/ebpf/sluice_ebpf.c:502-566`) calls `statfs(pin_dir)` and refuses to unlink unless `sfs.f_type == BPF_FS_MAGIC` (`0xcafe4a11`), restricts `unlink` strictly to allowlisted Sluice pin names (`sluice_rst_stats`, `sluice_rst_global`, `link_*`), and refuses `rmdir("/sys/fs/bpf")`. The TCX observer (`infra/ebpf/sluice_rst_obs.c`) is strictly read-only (`TCX_NEXT`), loop-free, and uses only non-GPL helpers.

---

### 3.4 TB-5 — CI/CD Supply Chain, Shell Hygiene & Web Workbench

#### `SEC-12` — Immutable SHA/Digest Pinning Across Virtax, GitHub Actions & Docker
- **Threat:** Mutable tag/branch hijacking or remote release-bucket tampering introducing malicious code into privileged KVM runners or OCI builds.
- **Mitigation:**
  - **In-repo Virtax `v0.1.20` checksums:** `infra/virtax-up.sh:152-186` verifies downloaded `virtax-install-linux-x86_64` and `vx-linux-x86_64.tar.gz` exclusively against the in-repo `infra/virtax-0.1.20.sha256` manifest (asserting exact 2-entry match).
  - **40-character commit-SHA GitHub Actions:** All 8 `uses:` entries across `.github/workflows/virtax-kvm.yml` and `.github/workflows/spike-assumptions.yml` are pinned to immutable 40-char commit SHAs (`actions/checkout`, `dtolnay/rust-toolchain`, `actions/setup-go`, `actions/upload-artifact`) under `permissions: contents: read`.
  - **64-character Docker image digests:** `infra/docker/Dockerfile.{demo-app,guestd,hostd}`, `infra/virtax-up.sh`, and `infra/run-p6-nginx-proof.sh` pin `rust:1-bookworm`, `registry:2`, and `nginx:alpine` to immutable `@sha256:...` multi-arch manifest digests.

#### `SEC-13` — Shell Quoting, Path Prefix Guards & Zero `argv` Secret Exposure
- **Threat:** Shell injection via root-sourced `.sluice-env`/`.bench-env` files, destructive `sudo rm -rf` on malformed eBPF directories, or transient secret exposure via `/proc/<pid>/cmdline`.
- **Mitigation:**
  - `infra/virtax-up.sh:292-298, 320` and `infra/run-kvm-proofs.sh:152-168` serialize all environment exports with Bash `printf '%q'` escaping into `0600` files.
  - `infra/ebpf/attach_rst_obs.sh:146-151` validates `PIN_DIR` and `RUN_DIR` against anchored regexes (`^/sys/fs/bpf/[A-Za-z0-9._-]+(/...)*$` and `^/run/[A-Za-z0-9._-]+(/...)*$`, forbidding `.`/`..` and double slashes) before any `sudo rm -rf` and emits JSON strictly via `jq -n --arg`.
  - Post-run secret-leak checks in `.github/workflows/{virtax-kvm,spike-assumptions}.yml` and `infra/run-kvm-proofs.sh:208-221` pass secrets via process substitution (`grep -Ff <(printf '%s\n' "${SECRET}") >/dev/null`), eliminating both `/proc/<pid>/cmdline` exposure and `pipefail`/`SIGPIPE` early-exit masking.

#### `SEC-14` — Web Workbench CSP, 5 MiB Upload Cap & Deep Receipt Validation
- **Threat:** Malicious or malformed JSON receipt bundles crashing the React workbench, exhausting browser memory, or executing untrusted script/resource loads.
- **Mitigation:**
  - **Strict CSP:** `web/index.html:5-8` enforces `<meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' http://127.0.0.1:* http://localhost:* https:; object-src 'none'; base-uri 'none';">` with zero `'unsafe-inline'` or `'unsafe-eval'`, and zero DOM XSS sinks exist in `web/src/**`.
  - **Bounded, deep validation:** `web/src/components/ZeroTrustSpecTab.tsx:120-156` and `web/src/lib/receiptLoader.ts:12-30, 207-552` enforce `MAX_RECEIPT_FILE_BYTES = 5 MiB` before `file.text()`, perform deep recursive structural validation on every nested array/object/primitive field across both `ProofReport` and `WorkbenchBundle` formats, and sanitize exported filenames via `sanitizeExportFilename`.

---

## 4. Operational Trade-Offs & Residual Notes

1. **`0o660` UDS startup order (`SLUICE_BEACON_GROUP`):** Because `UdsBeaconServer` defaults to `0o660` (fail-closed against unprivileged host users), starting `sluiced --beacon-uds` *before* `virtax-worker` creates the `virtax-sluice-hostd` account leaves the socket `0o660 root:root` unless `SLUICE_BEACON_GROUP` is configured to a pre-existing shared group. Provision the group before starting `sluiced` (see [`docs/OPERATORS_GUIDE.md`](OPERATORS_GUIDE.md#12-day-1-production-startup-systemd--beacon-uds-permissions)).
2. **Direct internet exposure & `X-Forwarded-*` headers:** `sluice-proxy` protects `X-Forwarded-*` and `X-Real-IP` headers from client `Connection:` deletion (`SEC-03`), assuming either trusted internal routing or an outer edge proxy that normalizes client forwarding headers. Do not trust unauthenticated client-supplied `X-Forwarded-For` values inside backends when exposing `sluice-proxy` directly to untrusted networks without stripping/rewriting at the edge.
3. **Single-node scope & security disclosures:** Sluice targets single-node stock Virtax `v0.1.20` deployments; multi-host EVPN/BGP fabric security and Virtax core (`virtax-control`, `virtax-worker`, `virtax-vmm`) hardening remain outside Sluice's process boundary. Upstream Virtax `FromPoint` identity issues are documented separately in [`docs/UPSTREAM_BUG_REPORT.md`](UPSTREAM_BUG_REPORT.md).
