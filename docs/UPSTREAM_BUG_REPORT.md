# Upstream Bug Report: `virtax-init` Keeps Stale Parent `machine` ID in Guest Services Across `FromPoint` Forks

> **Issue draft for `boxd-sh/virtax`** (per `CONTRIBUTING.md`, bug reports and design issues are filed directly without external PRs).
>
> - **Repository:** `boxd-sh/virtax`
> - **Affected Release & Rules Range:** Released `v0.1.20` (`applies: { from: 5, to: 9 }`, up to `NINTH = 9`); still present on upstream `main` (`b48799b`, where `cluster/src/rules.rs:111` advances to `TENTH = 10`, `from: 5, to: 10`)
> - **Component:** `guest/init` (`virtax-init`) — `guest/init/src/services.rs:177-188` & `:493` (plus call sites `:152, :193, :235, :297, :365, :487`), called from `guest/init/src/machine.rs:1140-1147`
> - **Severity:** High — breaks guest-service identity and `virtax.cluster.Hosted/WhoIs` mutual authentication on every `Machine.Create(FromPoint)` fork
> - **Standalone Reproducer:** `infra/repro-upstream-fork-keeper.sh` (self-contained, zero-dependency Go guest & host services on stock `v0.1.20` KVM)
> - **Pre-Filing Note (`CONTRIBUTING.md`):** Because stale guest-service `machine` IDs can cause cross-clone lease/identity collisions against `Hosted/WhoIs`, confirm with Boxd whether private disclosure via `contact@boxd.sh` (`[SECURITY VIRTAX]`) is preferred prior to opening a public GitHub issue, and attach the live captured KVM output from `./infra/repro-upstream-fork-keeper.sh` (`results/upstream-bug-repro.json`) when submitting.

---

## Summary

When a new microVM (`M_fork`) is created from a captured Point (`Machine.Create` with `start.from = FromPoint`), `virtax-init` updates `/sys/kernel/virtax/restored` (e.g. `1 point`) and receives the new forked machine ID in `BeginRequest.machine`, **but any already-running guest service (`[[cluster.guest_services]]`) continues holding the parent VM's `machine` ID (`M_parent`) permanently**:

1. If the guest service's `config` string is unchanged between parent and fork, `Services::keep_from` (`guest/init/src/services.rs:177-188`) sees `*current != order` as `false` and never calls `virtax.init.Guest/Configure` on the forked VM.
2. Even if an operator mutates the service's `config` on the forked VM via `virtax.control.inside.Inside/Services`, `Keeper::watch` (`guest/init/src/services.rs:493`) passes the immutable `self.machine` string captured when the parent VM first booted (`services.rs:193`) — so `Guest.Configure` **still delivers `M_parent` instead of `M_fork`**.

As a result, when `Hook(HOOK_AFTER_START_FROM_POINT)` fires, any guest service that sends its `ConfigureRequest.machine` ID to a host service (`[[cluster.host_services]]`) fails caller verification against `virtax.cluster.Hosted/WhoIs(peer_ipv4)` (which returns authoritative `Placed.id == M_fork`).

---

## Root Cause Analysis

On `FromPoint` start, `guest/init/src/machine.rs:1140-1147` handles `Begin` and delegates guest-service reconciliation to `self.services.keep`:

```rust
if made_from_another(state.begun.as_ref(), &request) {
    self.told.forget();
}
state.begun = Some(request.clone());
// ...
self.services.keep(&request.services, &request.machine);
```

Inside `Services::keep_from` (`guest/init/src/services.rs:177-188`), guest services that were already running when the parent VM's Point was captured remain alive in `kept` inside the restored memory image:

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
    // Keeper { machine: machine.to_owned(), ... } is only constructed on initial spawn (line 193).
}
```

Three compounding defects occur here:

1. **`Order::Run` omits `machine`:** Because `Order::Run` compares only `config`, identical configs across `M_parent` and `M_fork` make `*current != order` evaluate to `false`. `Keeper::watch` never wakes and `virtax.init.Guest/Configure` is skipped entirely.
2. **`Keeper.machine` is never updated (`services.rs:493`):** Inside `Keeper::watch` (`guest/init/src/services.rs:467-511`), `Running.configured` (`services.rs:365`) caches only `Option<String>` (the config text), `configured.as_ref() != Some(&config)` (`services.rs:487`) ignores machine identity, and `configure(&self.places, &self.name, &self.machine, &config, why)` (`services.rs:493`) always reads the `self.machine` string frozen at initial spawn on `M_parent`. Mutating `config` via `Inside.Services` wakes `Keeper::watch`, increments the guest service's `Configure` counter with `WHY_CONFIG_CHANGED`, and **still** passes `M_parent` as `ConfigureRequest.machine`.
3. **Async ordering gap between `Begin` and `Told(HOOK_AFTER_START_FROM_POINT)`:** `Services::keep` (`services.rs:131`) is a synchronous `fn` that posts to a `watch::Sender` and returns immediately. Right after `Init/Begin` returns, `virtax-worker` (`worker/bin/src/work.rs:8739-8743`) sends `Init/Told(HOOK_AFTER_START_FROM_POINT)` concurrently with `Keeper::watch`'s background `Guest/Configure` RPC. Even after adding `machine` to `Order::Run`, `HOOK_AFTER_START_FROM_POINT` will race `Guest/Configure(M_fork)` unless `Begin` or `Services::told` awaits an explicit configure completion ack from each target `Keeper`.

---

## Impact

- **Broken `Hosted/WhoIs` authentication for every forked VM:** A guest service pushing readiness beacons or telemetry to a `[[cluster.host_services]]` endpoint includes `ConfigureRequest.machine` (`M_parent`), while the host service resolves the TCP peer's real identity via `virtax.cluster.Hosted/WhoIs(peer_ip)` (`M_fork`). Strict caller verification rejects every legitimate `FromPoint` fork (`M_parent != M_fork` -> `403 Forbidden`).
- **Stale per-VM identity in logs, metrics, and leases:** Guest daemons that cache `ConfigureRequest.machine` for distributed lock ownership, metric labels, or per-VM certificate requests collide with the parent VM's identity across all forked clones.
- **No `Inside.Services` workaround:** Pushing a fresh config to the forked VM after boot triggers `WHY_CONFIG_CHANGED` with the stale parent `machine` ID still attached.

---

## 1-Command Standalone Reproduction (Stock Virtax `v0.1.20` KVM)

The reproducer in `infra/repro-upstream-fork-keeper.sh` is completely self-contained and requires **zero external project crates**: it embeds two minimal, stdlib-only Go 1.24 binaries (`repro-guest-svc` implementing `virtax.init.Guest/{Configure,Hook}` verbatim with zero self-heal, and `repro-host-svc` calling `virtax.cluster.Hosted/{WhoIs,Call}` with clean `200`/`403` responses and zero `502` noise).

Run on any Linux `x86_64` host (`kernel >= 6.17`, `/dev/kvm`, Docker, Go 1.24+, `jq`):

```bash
./infra/repro-upstream-fork-keeper.sh
```

If a stock `v0.1.20` cluster already running standalone `repro-host-svc` (`10.64.255.206:7491`) and `repro-guest-svc` is active:

```bash
SKIP_VIRTAX_UP=1 ./infra/repro-upstream-fork-keeper.sh
```

### What the Reproducer Does

1. Builds and pushes three `FROM scratch` stdlib Go images (`repro-guest-svc`, `repro-host-svc`, `repro-guest`) and bootstraps stock `boxd-sh/virtax v0.1.20` (unpatched release binaries, SHA-256 verified) with:
   - Host service `repro-host-svc` (`10.64.255.206:7491`) exposing `/v1/probe` (`Hosted/WhoIs` -> `Hosted/Call` -> `/repro.keeper.Inspector/Status`) and `/v1/ready` (verifies `claimed_machine == Hosted/WhoIs(peer_ip).id`, returning HTTP `200` on match and HTTP `403` on mismatch).
   - Guest service `repro-guest-svc` (`hooks = ["before-capture", "after-start-from-point", "after-wake"]`) storing `ConfigureRequest.{machine, config, why}` verbatim and counting `Configure` and `Hook` invocations with zero workarounds.
2. Creates parent microVM `M_parent` with `UsesService { service: "repro-guest-svc", config: '{"generation":1,...}' }` and verifies:
   - `Inspector/Status.machine_id == M_parent` (`configure_count == 1`)
   - `POST /v1/ready` with `claimed_machine = M_parent` passes `Hosted/WhoIs` with **`HTTP 200 {"verified": true, ...}`**.
3. Waits 3s post-boot settle, captures Point `P` (`vx machine capture M_parent`), copies `P.disks[0].disk`, and forks child VM `M_fork` via `vx machine create <disk_copy> --point <P> --wait`.
4. Queries `M_fork` directly:
   - `/sys/kernel/virtax/restored` inside `M_fork` advances (`seq >= 1`, `why = "point"`).
   - `GET /v1/probe` (via `Hosted/WhoIs(M_fork_ip)` -> `Hosted/Call(M_fork, "repro-guest-svc", "/repro.keeper.Inspector/Status")`) returns **`machine_id == M_parent`** (`configure_count` unchanged) despite `hook_count` incrementing from `HOOK_AFTER_START_FROM_POINT`.
   - `POST /v1/ready` from `M_fork` using its guest service's reported ID (`M_parent`) is rejected with **`HTTP 403 {"verified": false, "error": "spoofed_machine_id", "claimed": "<M_parent>", "actual": "<M_fork>"}`**.
5. Calls `virtax.control.inside.Inside/Services` on `M_fork` with a modified `config` JSON (`{"generation":2,...}`) to force `Keeper::watch` to invoke `Guest.Configure(WHY_CONFIG_CHANGED)`, then queries `GET /v1/probe` again:
   - `configure_count` increments (`1 -> 2`), `config` updates to `generation: 2`, and **`machine_id` STILL equals `M_parent`**, proving `Keeper.machine` itself was never updated.
6. Writes the complete live-KVM JSON evidence bundle to `results/upstream-bug-repro.json`.

### Expected vs. Actual Behavior

| Check on Forked VM `M_fork` | Expected | Actual on Stock `v0.1.20` |
|---|---|---|
| `/sys/kernel/virtax/restored` | `seq >= 1`, `why = "point"` | `seq >= 1`, `why = "point"` (correct) |
| `Guest.Configure` invoked before `HOOK_AFTER_START_FROM_POINT` | Yes, awaited with `ConfigureRequest.machine == M_fork` | **Skipped** when `config` is unchanged |
| `Inspector/Status.machine_id` after `FromPoint` fork | `M_fork` | **`M_parent`** (stale parent ID) |
| `POST /v1/ready` verified against `Hosted/WhoIs(M_fork_ip)` | `HTTP 200`, `verified: true` (`M_fork == M_fork`) | **HTTP `403` `spoofed_machine_id`** (`claimed: M_parent`, `actual: M_fork`) |
| `Inspector/Status.machine_id` after `Inside.Services` config change | `M_fork` (`configure_count == 2`) | **`M_parent`** (`configure_count == 2`, `Keeper.machine` never updated) |

### Output Artifact Schema (`results/upstream-bug-repro.json`)

Running `./infra/repro-upstream-fork-keeper.sh` on a Linux KVM host emits live measurements strictly from the run (attach the captured output snippet from `results/upstream-bug-repro.json` when filing the issue):

- `bug_reproduced`: `true` when parent returns `200` with `M_parent`, fork retains `M_parent`, and `Hosted/WhoIs` rejects with `403`.
- `parent_vm`: `{ machine_id, overlay_ip, restored_sysfs, guest_service_probe, host_verifier_ready_response, host_verifier_returned_200, configured_matches_actual }`.
- `golden_point_id`: captured Point ID `pnt_*`.
- `forked_vm.before_config_mutation`: `{ guest_service_reported_machine_id, expected_machine_id, configure_count, stale_parent_id_persisted, guest_service_probe, host_verifier_whois_ready_response, host_verifier_rejected_with_403_spoof }`.
- `forked_vm.after_inside_services_config_mutation`: `{ rpc_succeeded, configure_count_before, configure_count_after, guest_service_reported_machine_id, expected_machine_id, stale_parent_id_still_persisted, guest_service_probe }`.

---

## Proposed Fix

### 1. Carry `(config, machine)` Across `Order::Run` + `Running.configured`, Update All Call Sites, and Gate `HOOK_AFTER_START_FROM_POINT` on Configure Ack (`guest/init/src/services.rs`)

Track both `config` and `machine` in a small `Configured` struct, update every `Order::Run` / `Running.configured` site (`services.rs:152, :177-193, :235, :365, :487-493`), and publish an ack channel from `Keeper::watch` so `Services::told(HOOK_AFTER_START_FROM_POINT)` (or an `async fn Services::keep`) waits for `Guest.Configure(M_fork)` to complete before dispatching the post-restore hook:

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
struct Configured {
    config: String,
    machine: String,
}

#[derive(Clone, PartialEq, Eq)]
enum Order {
    Run(Configured),
    Stop,
}

#[derive(Debug, Clone)]
struct Running {
    pid: i32,
    configured: Option<Configured>, // services.rs:365 (was Option<String>)
}
```

Required call-site updates across `guest/init/src/services.rs`:

1. **`Services::resume` (`services.rs:152`):** Initialize `Running.configured` with `Some(Configured { config: service.config.clone(), machine: machine.to_owned() })` (or `None` if `handoff::Service` carried an earlier machine ID).
2. **`Services::keep_from` (`services.rs:177-207`):** Construct `let order = Order::Run(Configured { config: config_text(service), machine: machine.to_owned() });` and keep a `configured: watch::Receiver<Option<Configured>>` ack handle on `Kept` alongside `orders` and `pid`.
3. **`Services::hand_off` (`services.rs:235`):** Destructure `let Order::Run(Configured { config, .. }) = service.orders.borrow().clone() else { return None; };` so `handoff::Service` continues compiling cleanly.
4. **`Keeper::watch` (`services.rs:467-511`):** Compare both `config` and `machine` against `configured`, update `self.machine`, invoke `configure(...)`, and publish the completed `Configured` value on `self.configured_tx`:

```rust
let desired = match order {
    Order::Run(desired) => desired,
    Order::Stop => {
        return Outcome::Stopped {
            whole: self.end(pid, ended).await,
        };
    }
};
if configured.as_ref() != Some(&desired) {
    let machine_changed = self.machine != desired.machine;
    if machine_changed {
        self.machine = desired.machine.clone();
    }
    let why = if configured.is_none() {
        Why::Started
    } else if machine_changed {
        Why::Restored // or Why::ConfigChanged if keeping wire enum unchanged
    } else {
        Why::ConfigChanged
    };
    tokio::select! {
        status = &mut ended => {
            tracing::warn!(service = %self.name, status, "a guest service ended");
            return Outcome::Ended;
        }
        () = configure(&self.places, &self.name, &self.machine, &desired.config, why) => {
            configured = Some(desired.clone());
            self.configured_tx.send_replace(configured.clone());
            continue;
        }
        _ = self.orders.changed() => continue,
    }
}
```

5. **Async ordering barrier before `HOOK_AFTER_START_FROM_POINT` (`services.rs:131` / `services.rs:297` / `worker/bin/src/work.rs:8739-8743`):**
   Because `Services::keep` returns immediately after `watch::Sender::send_if_modified`, `virtax-worker` dispatches `Init/Told(HOOK_AFTER_START_FROM_POINT)` concurrently with `Keeper::watch`. Before sending `Guest.Hook(moment)` in `Services::told` (or by making `Services::keep` `async fn` and awaiting inside `Init::begin`), wait with a bounded timeout for each target service's `configured_rx` to match the current `Order::Run(desired)`:

```rust
// Inside Services::told() before calling client.hook(HookRequest { moment }):
if let Order::Run(desired) = current_order {
    let _ = tokio::time::timeout(
        HOOK_WAIT,
        configured_rx.wait_for(|done| done.as_ref() == Some(&desired)),
    )
    .await;
}
```

This eliminates the race between `Guest.Configure(M_fork)` and `Guest.Hook(HOOK_AFTER_START_FROM_POINT)` without blocking unrelated services.

### 2. Optional Proto Addition (`guest/init/proto/virtax/init/guest.proto`)

Optionally add a backward-compatible `Why` enum variant (matching Proposal C in `docs/UPSTREAM_RFC.md`):

```protobuf
enum Why {
  WHY_STARTED = 0;
  WHY_CONFIG_CHANGED = 1;
  // Machine identity changed after restoring from another machine's Point.
  WHY_RESTORED = 2;
}
```

*(Note: `guest/init/proto/virtax/init/guest.proto` in `v0.1.20` currently uses `WHY_STARTED = 0` and `WHY_CONFIG_CHANGED = 1`, so `WHY_RESTORED = 2` is wire-compatible with all existing `v0.1.20` guest services that overwrite their cached `machine_id` on every `Configure` call.)*

### 3. Suggested Regression Tests

1. **Unit test in `guest/init/src/services.rs`:** Call `Services::keep` with `(config="{}", machine="mch_parent")`, then call `Services::keep` with `(config="{}", machine="mch_fork")` followed immediately by `Services::told(Hook::AfterStartFromPoint)`; assert `Guest.Configure(machine="mch_fork")` completes strictly **before** `Guest.Hook(AfterStartFromPoint)` is delivered.
2. **Unit test for config mutation after fork:** Call `Services::keep` with `(config="{\"a\":1}", machine="mch_fork")` and verify `ConfigureRequest.machine == "mch_fork"`.
3. **KVM integration test:** Run `./infra/repro-upstream-fork-keeper.sh` and assert `forked_vm.before_config_mutation.guest_service_reported_machine_id == forked_vm.actual_machine_id` (`bug_reproduced == false` once fixed).

---

## Workaround on Unpatched Stock Virtax `v0.1.20`

Until `virtax-init` ships this fix, a `[[cluster.host_services]]` daemon receiving guest beacons from `FromPoint` clones must treat `virtax.cluster.Hosted/WhoIs(peer_ipv4).id` as the sole authoritative machine identity when a forked guest service signals a carried restore (`restored_seq >= 1`), while continuing to reject cross-VM spoofing (`claimed_machine` belonging to an unrelated live VM) with `403 Forbidden`.
