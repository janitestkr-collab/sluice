# Upstream RFC: Native Connection-Drain Hooks and Immutable `Placed.origin_point` Metadata for `boxd-sh/virtax`

- **Status:** Design RFC / Issue Proposal (per `CONTRIBUTING.md`, `boxd-sh/virtax` accepts design issues and does not merge external PRs)
- **Target Baseline:** `boxd-sh/virtax` `v0.1.20` (`applies: { from: 5, to: 9 }`)
- **Author:** Sluice Contributors
- **License Note:** Protocol additions below target the `Apache-2.0` interface layer (`cluster/proto/**`, `control/api/proto/**`) and describe internal changes for Boxd maintainers inside `virtax-ingress`, `virtax-cluster`, and `virtax-worker`.

---

## 1. Motivation

While building **Sluice** — a zero-patch L7/gRPC ingress proxy and warm-Point burst autoscaler on stock Virtax `v0.1.20` — we verified four concrete limitations directly in the `v0.1.20` codebase that prevent zero-downtime rolling upgrades, upstream HTTP/2 (`h2c`) / gRPC serving, and tamper-resistant fork lineage checks without an external host-side proxy:

1. **Stateless L4 cutover resets live TCP streams (`ingress/ebpf/src/edge.rs:28-59`):**
   In `decide()`, `at_the_edge` looks up `maps::public(&port)` on every inbound packet, unconditionally rewrites the destination IP/port to `public.address:public.port`, and only inserts the return mapping into `VIRTAX_ENTERED` (`maps::entered(&entered, back(flow.destination))`) *after* rewriting. Updating a public port target via `virtax.control.port.Port/Point` (`vx port route`) causes the very next packet of every established TCP connection to be DNATed to the new machine, which responds with `TCP RST` or drops the segment.
2. **Per-connection `Host` snapshot pins keep-alive, HTTP/2, and WebSocket clients (`ingress/bin/src/proxy/secure.rs:118`):**
   When `secure::handle` accepts a TLS connection for `Served::Host(host)`, it clones `host` once at TLS accept and moves `Box::new(host.clone())` into `Forwarding::new(...)`. Inside `Forwarding::pass`, `wakes.reach(&self.learned, host)` resolves the static `host.to` captured at accept time rather than re-reading the current `HostTarget` from `self.learned`. Calling `virtax.control.host.Host/Point` (`vx host route`) leaves every open HTTP/1.1 keep-alive, HTTP/2, and WebSocket connection pinned to the old VM, which fails with `502 Bad Gateway` or abrupt EOF once the old machine stops.
3. **Hardcoded upstream HTTP/1.1 blocks gRPC and HTTP/2 (`ingress/bin/src/proxy/forward.rs:144`):**
   `Forwarding::pass` unconditionally forces `parts.version = Version::HTTP_11;` and strips `TE` / `TRAILER` in `HOP_BY_HOP` for all `MODE_HTTP` hosts, preventing end-to-end HTTP/2 (`h2c`) and gRPC trailer delivery even though the downstream listener already negotiates ALPN `h2` (`secure.rs`).
4. **Transient `Placed.from` drops Point lineage after startup (`cluster/proto/virtax/cluster/cluster.proto:238-270`, `worker/bin/src/services/hosted.rs:58-65`):**
   `virtax.cluster.Placed` carries `optional string from = 14`, which represents the *pending* point a machine should start, move, or wake from. Once the worker confirms the machine has entered `PHASE_RUNNING` or `PHASE_PAUSED`, `from` is cleared to `None` (and overwritten on hibernation or live moves). Consequently, when a Host Service calls `virtax.cluster.Hosted/WhoIs(WhoIsRequest { address })` for a running VM forked from a golden Point, `Placed.from` is already `None`. Host services must fall back to mutable user `labels` or out-of-band control-plane queries to verify fork lineage.

This RFC proposes two focused, backward-compatible upstream additions — **Proposal A (Connection-Drain Hooks + Optional `h2c` Upstream)** and **Proposal B (Immutable `Placed.origin_point` Metadata)** — plus two small observability improvements discovered during kernel/eBPF integration.

---

## 2. Proposal A: Native Connection-Drain Hooks & Optional Upstream `h2c`

### 2.1 L4 Port Draining in `ingress/ebpf` (`edge.rs`)

Currently, `ingress/ebpf/src/edge.rs:28-59` only populates `VIRTAX_ENTERED` (`LruHashMap<FlowKey, Back>`) for return traffic (`back_out`). It has no forward flow table for established ingress connections.

**Proposed Change:**
1. Add a pinned `VIRTAX_INGRESS_FLOWS` `LruHashMap<FlowKey, Point>` (keyed by `(client_addr, client_port, public_addr, public_port, proto)`) checked **before** `maps::public(&port)` in `edge.rs:decide()`:
   - For TCP packets with `SYN && !ACK` (or first UDP datagram), resolve `maps::public(&port)` as today, insert `(forward_key -> machine)` into `VIRTAX_INGRESS_FLOWS`, and record `VIRTAX_ENTERED` for the reverse path.
   - For established non-`SYN` TCP packets, look up `VIRTAX_INGRESS_FLOWS` first; if an entry exists and `maps::net(entry.address)` is still reachable, forward to the pinned `entry` instead of `maps::public(&port)`.
   - Evict or mark the flow entry on `FIN`/`RST` (or LRU expiry when the old machine stops and disappears from `VIRTAX_NETS`).
2. Add an optional drain window to `virtax.control.port.PointRequest` (`control/api/proto/virtax/control/port.proto:47-50`):

```protobuf
message PointRequest {
  string port = 1;
  virtax.cluster.Target to = 2;
  // Optional grace period in milliseconds during which established TCP flows
  // continue routing to the previous target while new SYN connections route to `to`.
  // Absent or 0 preserves immediate v0.1.20 stateless cutover semantics.
  optional uint64 drain_ms = 3;
}
```

**Backward Compatibility:** Callers omitting `drain_ms` keep exact `v0.1.20` behavior. Callers setting `drain_ms > 0` get zero-`RST` TCP handoff at kernel line rate without an external L4 proxy.

### 2.2 L7 Host Draining, Live Target Re-Read & Optional `h2c` in `ingress/bin`

Currently:
- `secure.rs:118` clones `Host` once per TLS connection and passes `Upstream::Machine { host: Box::new(host.clone()), wakes }` into `Forwarding`.
- `forward.rs:101` calls `wakes.reach(&self.learned, host)` using that stale `Host` snapshot.
- `forward.rs:144` forces `parts.version = Version::HTTP_11;`.
- `cluster/proto/virtax/cluster/ingress.proto:98-101` defines a scalar `HostTarget { string machine = 1; uint32 port = 2; }`.

**Proposed Changes:**
1. **Per-request `HostTarget` lookup (`secure.rs`, `forward.rs`):**
   Store `HostId` (not a cloned `Host`) inside `Upstream::Machine`. On each inbound HTTP request in `Forwarding::pass`, read the latest `Host` from `self.learned.borrow()` so newly arrived HTTP/1.1 keep-alive requests and HTTP/2 streams immediately observe `Host.Point` updates while already in-flight response bodies and upgraded WebSockets finish cleanly against their original upstream stream.
2. **Optional drain hook & active-stream fence (`host.proto`, `ingress.proto`):**
   Track an `AtomicUsize` of active requests + upgraded WebSockets per `(HostId, MachineId)` inside `virtax-ingress` and expose drain readiness via an optional `drain_ms` parameter on `virtax.control.host.PointRequest` (and/or a `Cluster.Events` `HostDrained { host, machine }` event once all ingress nodes report `in_flight == 0` for the retired target). This gives orchestrators a deterministic fence before calling `Machine.Stop` or `Machine.Hibernate`.
3. **Optional upstream `h2c` mode for gRPC (`ingress.proto`, `forward.rs`):**
   Add an opt-in upstream protocol selector on `HostTarget` (defaulting to `UPSTREAM_HTTP1` for full compatibility):

```protobuf
enum UpstreamProtocol {
  UPSTREAM_PROTOCOL_HTTP1 = 0;
  UPSTREAM_PROTOCOL_H2C = 1;
}

message HostTarget {
  string machine = 1;
  uint32 port = 2;
  optional UpstreamProtocol protocol = 3;
}
```

When `protocol == UPSTREAM_PROTOCOL_H2C`:
- Use a `.http2_only(true)` `hyper_util::client::legacy::Client` pool instead of forcing `parts.version = Version::HTTP_11;` (`forward.rs:144`).
- Preserve `TE: trailers` in `strip()` (`forward.rs:39-46`) while continuing to strip invalid HTTP/2 hop-by-hop headers (`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`).
- Keep `Wakes::reach` (`wake.rs:16`, `WAKING = 10s`) unchanged for single-target wake-on-request hosts; on `MODE_HTTP` drain, emit RFC 9113 §6.8 two-step `GOAWAY` (`MAX_STREAM_ID` -> short grace -> `last_stream_id`) before closing idle downstream HTTP/2 sessions.

---

## 3. Proposal B: Immutable `Placed.origin_point` Metadata

### 3.1 Exact Gap in `v0.1.20`

In `cluster/proto/virtax/cluster/cluster.proto:238-270`, `Placed` ends at field `21`:

```protobuf
message Placed {
  string id = 1;
  // ...
  optional string from = 14;
  // ...
  optional virtax.machine.Needs needs = 21;
}
```

`worker/bin/src/services/hosted.rs:58-65` returns `Placed` directly from `virtax.cluster.Hosted/WhoIs(WhoIsRequest { address })`:

```rust
async fn who_is(&self, request: Request<WhoIsRequest>) -> Result<Response<Placed>, Status> {
    let address = request.into_inner().address;
    (self.who)(&address)
        .map(Response::new)
        .ok_or_else(|| no_such_caller(&address))
}
```

Because `Placed.from` (`field 14`) is cleared to `None` once the machine finishes starting from a Point (and replaced by transient `*.hibernate.*` or `*.move.*` point IDs during lifecycle transitions), `Hosted/WhoIs` cannot tell a Host Service whether a running VM was originally forked from golden Point `pnt_...` or booted from a cold OCI disk.

### 3.2 Proposed Schema Addition

Add one immutable field to `virtax.cluster.Placed` (`cluster/proto/virtax/cluster/cluster.proto`):

```protobuf
message Placed {
  // ... existing fields 1..=21 unchanged ...

  // Immutable ID of the user Point this machine was originally created from
  // (`Machine.Create` with `from_point`), if any. Unlike transient `from` (field 14),
  // this field is never cleared on start completion and never overwritten by
  // internal hibernation or live-move points. Absent for cold OCI/EFI machines
  // and machines created under earlier cluster rules.
  optional string origin_point = 22;
}
```

### 3.3 Semantics, Rules Bump & Wire Compatibility

- **Immutability:** Populated strictly inside `apply` during `CreateMachine` when `start.from` references a Point; never mutated on `Start`, `Hibernate`, `Wake`, `Move`, or `Point.Remove` (retaining the historical Point ID even if the Point is later unpinned/removed, matching audit and lineage needs).
- **Rules Compatibility:** Gated cleanly behind the next agreed `rules` increment (identical to how `needs = 21` was gated under rules 8 in `cluster.proto:267-269`). Machines created under earlier rules decode cleanly with `origin_point = None`.
- **Zero Worker Overhead:** Because `worker` already holds the agreed `Placed` row to answer `Hosted/WhoIs`, exposing `origin_point` requires zero extra RPCs, zero new worker maps, and zero changes to `Hosted/WhoIs` wire framing.
- **Immediate Ecosystem Benefits:**
  - Burst autoscalers (`sluice-hostd`) can cryptographically distinguish warm-Point burst clones from cold templates directly inside `Hosted/WhoIs` without trusting mutable `Placed.labels`.
  - Zero-secret egress gateways (Issue `#1432`) can deterministically detect forked VMs and revoke or downgrade parent credentials without racing `Cluster.Events`.

---

## 4. Two Minor Observability Ergonomics Notes (`v0.1.20`)

While implementing read-only kernel and eBPF telemetry in `crates/sluice-sys` (consuming only `GPL-2.0-only OR MIT` ABI and map layout definitions), we encountered two minor host-side friction points worth flagging:

1. **Pinning `VIRTAX_DROPS` (`worker/ebpf/src/maps.rs:149`):**
   Thirty-four worker maps are pinned under `/sys/fs/bpf/virtax-net/`, whereas `VIRTAX_DROPS` is declared via `PerCpuArray::with_max_entries(reason::MOST, 0)` (unpinned). External read-only monitors must enumerate every kernel BPF map via `bpf(BPF_MAP_GET_NEXT_ID)` + `BPF_OBJ_GET_INFO_BY_FD` to locate it. Pinning `VIRTAX_DROPS` at `/sys/fs/bpf/virtax-net/VIRTAX_DROPS` (and `/sys/fs/bpf/virtax-ingress/VIRTAX_DROPS` on ingress) would allow direct `bpf_obj_get` lookups with least privilege.
2. **Distributing `virtax-module-look` or Versioning `/dev/virtax-control` ABI v2:**
   Stock `virtax-server-*.tar.gz` installs `virtax_host` DKMS without the `virtax-module-look` CLI binary. Sluice reads `/sys/module/virtax_host/parameters/abi` (`== 2`) and issues `HELD` (`_IOWR('x', 12, 40)`) and `REGIONS` (`_IOWR('x', 16, 40)`) directly. Either shipping `virtax-module-look` in the server tarball or documenting the `HELD`/`REGIONS` ABI v2 contract as a stable read-only interface would eliminate duplicate ioctl wrappers across third-party tools.

---

## 5. Mapping to Sluice Today (Zero-Patch Stock `v0.1.20`)

| Capability | Stock Virtax `v0.1.20` | Sluice Today (Zero Patches) | With This RFC Upstream |
|---|---|---|---|
| Graceful cutover without `TCP RST` / `502` | `edge.rs:28-59` & `secure.rs:118` reset/pin live flows | `sluice-proxy` (`ArcSwap` + RAII `TrackedBody` drain + `Machine.Stop` fence) | Native `drain_ms` in `virtax-ingress` for single-target hosts; Sluice focuses on multi-replica pools, canary SLOs & burst elasticity |
| Upstream HTTP/2 & gRPC (`h2c` trailers) | `forward.rs:144` forces `Version::HTTP_11` | `sluice-proxy` end-to-end `h2c` + TLS ALPN `h2` + RFC 9113 two-step `GOAWAY` | Native `UPSTREAM_PROTOCOL_H2C` on `HostTarget` |
| Fork lineage inside `Hosted/WhoIs` | `Placed.from` cleared on start | `sluice.origin_point` label cross-checked with `Hosted/WhoIs` + SQLite WAL | Immutable, unforgeable `Placed.origin_point` (field `22`) |
| `VIRTAX_DROPS` & CoW RAM telemetry | Unpinned map + raw `/dev/virtax-control` ioctls | `sluice-sys` `BPF_MAP_GET_NEXT_ID` scan + ABI v2 `HELD(12)`/`REGIONS(16)` | Direct pinned `VIRTAX_DROPS` path + documented ABI v2 / `virtax-module-look` |
