# Upstream RFC: Native Connection-Drain Hooks, Immutable `Placed.origin_point`, and `FromPoint` Guest Service Reconfiguration for `boxd-sh/virtax`

- **Status:** Design RFC / Issue Proposal (per `CONTRIBUTING.md`, `boxd-sh/virtax` accepts design issues and does not merge external PRs)
- **Target Baseline:** `boxd-sh/virtax` `v0.1.20` (`applies: { from: 5, to: 9 }`; source line citations verified against upstream `main` `b48799b`)
- **Author:** Sluice Contributors
- **License Note:** Protocol additions below target the `Apache-2.0` interface layer (`cluster/proto/**`, `control/api/proto/**`, `guest/init/proto/**`) and describe internal changes for Boxd maintainers inside `virtax-ingress`, `virtax-cluster`, `virtax-worker`, and `virtax-init`.

---

## 1. Motivation

While building **Sluice** — a zero-patch L7/gRPC ingress proxy and warm-Point burst autoscaler on stock Virtax `v0.1.20` — we verified five concrete limitations and one guest-init bug directly in the `v0.1.20` codebase that affect zero-downtime rolling upgrades, upstream HTTP/2 (`h2c`) / gRPC serving, tamper-resistant fork lineage checks, and `FromPoint` guest service identity:

1. **Stateless L4 cutover resets live TCP streams (`ingress/ebpf/src/edge.rs:29-63`):**
   In `decide()`, `at_the_edge` looks up `maps::public(&port)` on every inbound packet, unconditionally rewrites the destination IP/port to `public.address:public.port`, and only inserts the return mapping into `VIRTAX_ENTERED` (`maps::entered(&entered, back(flow.destination))`) *after* rewriting. Updating a public port target via `virtax.control.port.Port/Point` (`vx port route`) causes the very next packet of every established TCP connection to be DNATed to the new machine, which responds with `TCP RST` or drops the segment.
2. **Per-connection `Host` snapshot pins keep-alive, HTTP/2, and WebSocket clients (`ingress/bin/src/proxy/secure.rs:122, 221-226`):**
   When `secure::handle` accepts a TLS connection for `Served::Host(host)`, it clones `host` once at accept (`secure.rs:122`, `let host = host.clone();`) and moves `Upstream::Machine { host: Box::new(host.clone()), wakes }` into `Forwarding::new(...)` (`secure.rs:221-226`). Inside `Forwarding::pass`, `wakes.reach(&self.learned, host)` resolves the static `host.to` captured at accept time rather than re-reading the current `HostTarget` from `self.learned`. Calling `virtax.control.host.Host/Point` (`vx host route`) leaves every open HTTP/1.1 keep-alive, HTTP/2, and WebSocket connection pinned to the old VM, which fails with `502 Bad Gateway` or abrupt EOF once the old machine stops.
3. **Hardcoded upstream HTTP/1.1 blocks gRPC and HTTP/2 (`ingress/bin/src/proxy/forward.rs:141`):**
   `Forwarding::pass` unconditionally forces `parts.version = Version::HTTP_11;` and strips `TE` / `TRAILER` in `HOP_BY_HOP` (`forward.rs:41-48, 202-221`) for all `MODE_HTTP` hosts, preventing end-to-end HTTP/2 (`h2c`) and gRPC trailer delivery even though the downstream listener already negotiates ALPN `h2` (`secure.rs`).
4. **Transient `Placed.from` drops Point lineage after startup (`cluster/proto/virtax/cluster/cluster.proto:238-270`, `worker/bin/src/services/hosted.rs:58-65`):**
   `virtax.cluster.Placed` carries `optional string from = 14`, which represents the *pending* point a machine should start, move, or wake from. Once the worker confirms the machine has entered `PHASE_RUNNING` or `PHASE_PAUSED`, `from` is cleared to `None` (and overwritten on hibernation or live moves). Consequently, when a Host Service calls `virtax.cluster.Hosted/WhoIs(WhoIsRequest { address })` for a running VM forked from a golden Point, `Placed.from` is already `None`. Host services must fall back to mutable user `labels` or out-of-band control-plane queries to verify fork lineage.
5. **Stale guest service `machine` ID across `FromPoint` forks (`guest/init/src/services.rs:177-188`):**
   When a new VM forks from a golden Point (`Machine.Create` with `start.from = FromPoint`), `guest/init/src/machine.rs:1146` invokes `self.services.keep(&request.services, &request.machine)`. Because the guest service is already running inside the restored memory snapshot, `Services::keep_from` (`guest/init/src/services.rs:177-188`) finds `kept.get(&service.service)` present, compares only `Order::Run { config }`, and never updates `Keeper.machine` or re-calls `virtax.init.Guest/Configure` with the new forked machine ID. Every forked guest service keeps reporting the parent golden VM's ID after `Hook(AfterStartFromPoint)` (standalone reproducer in `docs/UPSTREAM_BUG_REPORT.md` and `infra/repro-upstream-fork-keeper.sh`).

This RFC proposes three focused, backward-compatible upstream additions — **Proposal A (Connection-Drain Hooks + Optional `h2c` Upstream)**, **Proposal B (Immutable `Placed.origin_point` Metadata)**, and **Proposal C (`FromPoint` Guest Service Identity Refresh in `virtax-init`)** — plus two small observability improvements discovered during kernel/eBPF integration.

---

## 2. Proposal A: Native Connection-Drain Hooks & Optional Upstream `h2c`

### 2.1 L4 Port Draining in `ingress/ebpf` (`edge.rs`)

Currently, `ingress/ebpf/src/edge.rs:29-63` only populates `VIRTAX_ENTERED` (`LruHashMap<FlowKey, Back>`) for return traffic (`back_out`). It has no forward flow table for established ingress connections.

**Important `AnswersLeave::FromWorker` Constraint:** Under Virtax's `AnswersLeave::FromWorker` path (`ingress/ebpf/src/edge.rs:70-74`, `worker/ebpf/src/machine.rs:138-148`), return packets leave directly from the worker node (`answer::send`) and **never traverse `ingress/ebpf/src/edge.rs` again**. Therefore, `edge.rs` cannot rely on observing server-side `FIN`/`RST` segments to evict forward flow entries.

**Proposed Change:**
1. Add a pinned `VIRTAX_INGRESS_FLOWS` `LruHashMap<FlowKey, Point>` (keyed by `(client_addr, client_port, public_addr, public_port, proto)`) checked **before** `maps::public(&port)` in `edge.rs:decide()`:
   - For TCP packets with `SYN && !ACK` (or first UDP datagram), resolve `maps::public(&port)` as today, insert `(forward_key -> machine, last_seen_ns)` into `VIRTAX_INGRESS_FLOWS`, and record `VIRTAX_ENTERED` for the reverse path.
   - For established non-`SYN` TCP packets, look up `VIRTAX_INGRESS_FLOWS` first; if an entry exists, is within its drain TTL, and `maps::net(entry.address)` is still reachable, forward to the pinned `entry` instead of `maps::public(&port)`.
   - Evict forward flow entries via **client-side `FIN`/`RST` observed on inbound traffic**, **LRU + idle TTL expiry**, and **`maps::net(entry.address)` liveness checks** (which immediately drop stale pins once the retired machine stops and disappears from `VIRTAX_NETS`), keeping eviction fully sound under both `AnswersLeave::FromWorker` and ingress-return topologies.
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
- `secure.rs:122` clones `Host` once per TLS connection (`let host = host.clone();`) and `secure.rs:221-226` passes `Upstream::Machine { host: Box::new(host.clone()), wakes }` into `Forwarding::new(...)`.
- `forward.rs:101` calls `wakes.reach(&self.learned, host)` using that stale `Host` snapshot.
- `forward.rs:141` forces `parts.version = Version::HTTP_11;`.
- `cluster/proto/virtax/cluster/ingress.proto:104-107` defines a scalar `HostTarget { string machine = 1; uint32 port = 2; }`.

**Proposed Changes:**
1. **Per-request `HostTarget` lookup (`secure.rs`, `forward.rs`):**
   Store `HostId` (not a cloned `Host`) inside `Upstream::Machine`. On each inbound HTTP request in `Forwarding::pass`, read the latest `Host` from `self.learned.borrow()` so newly arrived HTTP/1.1 keep-alive requests and HTTP/2 streams immediately observe `Host.Point` updates while already in-flight response bodies and upgraded WebSockets finish cleanly against their original upstream stream.
2. **Optional drain hook & active-stream fence (`host.proto`, `ingress.proto`):**
   Track an `AtomicUsize` of active requests + upgraded WebSockets per `(HostId, MachineId)` inside `virtax-ingress` and expose drain readiness via an optional `drain_ms` parameter on `virtax.control.host.PointRequest` (and/or a `Cluster.Events` `HostDrained { host, machine }` event once all ingress nodes report `in_flight == 0` for the retired target). This gives orchestrators a deterministic fence before calling `Machine.Stop` or `Machine.Hibernate`.
3. **Optional upstream `h2c` mode for gRPC (`ingress.proto`, `forward.rs`):**
   Add an opt-in upstream protocol selector on `HostTarget` (defaulting to `UPSTREAM_PROTOCOL_HTTP1` for full compatibility):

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
- Use a `.http2_only(true)` `hyper_util::client::legacy::Client` pool instead of forcing `parts.version = Version::HTTP_11;` (`forward.rs:141`).
- Preserve `TE: trailers` in `HOP_BY_HOP` / `strip()` (`forward.rs:41-48, 202-221`) while continuing to strip invalid HTTP/2 hop-by-hop headers (`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`).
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
  // (`Machine.Create` with `start.from = FromPoint`), if any. Unlike transient `from` (field 14),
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

## 4. Proposal C: Re-Invoke `Guest.Configure` With Updated `machine` ID on `FromPoint` Forks (`guest/init/src/services.rs:177-188`)

### 4.1 Exact Upstream Bug in `v0.1.20`

When a machine starts via `FromPoint`, `virtax-init` handles `Begin` in `guest/init/src/machine.rs:1140-1147`:

```rust
if made_from_another(state.begun.as_ref(), &request) {
    self.told.forget();
}
state.begun = Some(request.clone());
// ...
self.services.keep(&request.services, &request.machine);
```

Inside `Services::keep_from` (`guest/init/src/services.rs:177-188`), every guest service that was already running when the parent golden Point was captured is present in `kept`:

```rust
for service in wanted {
    let order = Order::Run {
        config: config_text(service),
    };
    if let Some(known) = kept.get(&service.service) {
        known.orders.send_if_modified(|current| {
            let changed = *current != order;
            *current = order.clone();
            changed
        });
        continue;
    }
    // ... Keeper { machine: machine.to_owned(), ... } only initialized on first spawn!
}
```

Because `Order::Run` carries only `config` (not `machine`) and `Keeper.machine` is captured once at spawn (`services.rs:193`) and read inside `Keeper::watch` (`services.rs:493`):

1. When a forked VM retains the same guest-service `config` as its parent Point, `*current != order` is `false`, so `Keeper::watch` never wakes and never calls `virtax.init.Guest/Configure`.
2. Even if `config` *does* change on the fork, `Keeper::watch` passes the stale parent `self.machine` string to `configure(&self.places, &self.name, &self.machine, &config, why)`.
3. Consequently, when `Hook(AfterStartFromPoint)` fires on the forked VM, any guest service that cached `ConfigureRequest.machine` (such as a readiness beacon daemon or per-VM telemetry agent) still identifies itself as the **parent golden VM's machine ID**, causing cryptographic caller checks against `virtax.cluster.Hosted/WhoIs` to reject every real `FromPoint` fork with `403`.

### 4.2 Proposed Fix & Wire Addition

1. **Carry `machine` in `Order::Run` inside `guest/init/src/services.rs`:**
   Change `Order::Run { config: String }` to `Order::Run { config: String, machine: String }`, and compare both `(config, machine)` in `Services::keep_from` (`services.rs:177-188`) and `Keeper::watch` (`services.rs:467-511`). When `machine` changes across a `FromPoint` fork, update `self.machine` and invoke `Guest.Configure` **before** dispatching `Hook(AfterStartFromPoint)` (see `docs/UPSTREAM_BUG_REPORT.md` for the async `Begin`/`Told` ordering barrier and standalone reproducer `infra/repro-upstream-fork-keeper.sh`).
2. **Add an explicit `Why` variant (optional, backward-compatible) in `guest/init/proto/virtax/init/guest.proto`:**

```protobuf
enum Why {
  WHY_STARTED = 0;
  WHY_CONFIG_CHANGED = 1;
  // Machine identity changed after restoring from another machine's Point.
  WHY_RESTORED = 2;
}
```

**Backward Compatibility:** Upstream `guest/init/proto/virtax/init/guest.proto:12-15` defines `WHY_STARTED = 0` and `WHY_CONFIG_CHANGED = 1`; appending `WHY_RESTORED = 2` preserves exact wire compatibility for all deployed `v0.1.20` guest services. Existing guest services that ignore `Why` and overwrite their cached `machine_id` on `Guest.Configure` automatically receive the true forked `machine_id` before `AfterStartFromPoint` runs, with zero extra guest privileges and zero config-change workarounds.

---

## 5. Two Minor Observability Ergonomics Notes (`v0.1.20`)

While implementing read-only kernel and eBPF telemetry in `crates/sluice-sys` (consuming only `GPL-2.0-only OR MIT` ABI and map layout definitions), we encountered two minor host-side friction points worth flagging:

1. **Pinning `VIRTAX_DROPS` (`worker/ebpf/src/maps.rs:149`):**
   Thirty-two worker maps are pinned (30 under `/sys/fs/bpf/virtax-net/` plus 2 single-node maps under `/sys/fs/bpf/virtax-single-node/`), whereas `VIRTAX_DROPS` is declared via `PerCpuArray::with_max_entries(reason::MOST, 0)` (unpinned). External read-only monitors must enumerate every kernel BPF map via `bpf(BPF_MAP_GET_NEXT_ID)` + `BPF_OBJ_GET_INFO_BY_FD` to locate it. Pinning `VIRTAX_DROPS` at `/sys/fs/bpf/virtax-net/VIRTAX_DROPS` (and `/sys/fs/bpf/virtax-ingress/VIRTAX_DROPS` on ingress) would allow direct `bpf_obj_get` lookups with least privilege.
2. **Distributing `virtax-module-look` or Versioning `/dev/virtax-control` ABI v2:**
   Stock `virtax-server-*.tar.gz` installs `virtax_host` DKMS without the `virtax-module-look` CLI binary. Sluice reads `/sys/module/virtax_host/parameters/abi` (`== 2`) and issues `HELD` (`_IOWR('x', 12, 40)`) and `REGIONS` (`_IOWR('x', 16, 40)`) directly. Either shipping `virtax-module-look` in the server tarball or documenting the `HELD`/`REGIONS` ABI v2 contract as a stable read-only interface would eliminate duplicate ioctl wrappers across third-party tools.

---

## 6. Mapping to Sluice Today (Zero-Patch Stock `v0.1.20`)

| Capability | Stock Virtax `v0.1.20` | Sluice Today (Zero Patches) | With This RFC Upstream |
|---|---|---|---|
| Graceful cutover without `TCP RST` / `502` | `edge.rs:29-63` & `secure.rs:122, 221-226` reset/pin live flows | `sluice-proxy` (`ArcSwap` + RAII `TrackedBody` drain + `Machine.Stop` fence) | Native `drain_ms` in `virtax-ingress` for single-target hosts (client-side `FIN`/`RST` + TTL + `maps::net` liveness under `AnswersLeave::FromWorker`); Sluice focuses on multi-replica pools, canary SLOs & burst elasticity |
| Upstream HTTP/2 & gRPC (`h2c` trailers) | `forward.rs:141` forces `Version::HTTP_11` | `sluice-proxy` end-to-end `h2c` + TLS ALPN `h2` + RFC 9113 two-step `GOAWAY` | Native `UPSTREAM_PROTOCOL_H2C` on `HostTarget` |
| Fork lineage inside `Hosted/WhoIs` | `Placed.from` cleared on start | `sluice.origin_point` label cross-checked with `Hosted/WhoIs` + SQLite WAL | Immutable, unforgeable `Placed.origin_point` (field `22`) |
| Guest service identity after `FromPoint` fork | `services.rs:177-188` keeps stale parent `Keeper.machine` | `sluice-hostd` resolves authoritative `Placed.id` via `Hosted/WhoIs(peer_v4)` while still rejecting explicit spoofs with `403` | `virtax-init` re-invokes `Guest.Configure` (`WHY_RESTORED`) with the forked `machine` ID before `AfterStartFromPoint` |
| `VIRTAX_DROPS` & CoW RAM telemetry | Unpinned map + raw `/dev/virtax-control` ioctls | `sluice-sys` `BPF_MAP_GET_NEXT_ID` scan + ABI v2 `HELD(12)`/`REGIONS(16)` | Direct pinned `VIRTAX_DROPS` path + documented ABI v2 / `virtax-module-look` |
