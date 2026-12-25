# Upstream Bug Report: `virtax-init` Keeps Stale Parent `machine` ID in Guest Services Across `FromPoint` Forks

> **Ready-to-file issue draft for `boxd-sh/virtax`** (per `CONTRIBUTING.md`, design and bug reports are submitted as GitHub issues).
>
> - **Repository:** `boxd-sh/virtax`
> - **Affected Version:** `v0.1.20` (`applies: { from: 5, to: 9 }`)
> - **Component:** `guest/init` (`virtax-init`) — `guest/init/src/services.rs:180-192` & `:488`, called from `guest/init/src/machine.rs:1140-1147`
> - **Severity:** High — breaks guest-service identity and `virtax.cluster.Hosted/WhoIs` mutual authentication on every `Machine.Create(FromPoint)` fork
> - **Reproducer:** [`infra/repro-upstream-fork-keeper.sh`](../infra/repro-upstream-fork-keeper.sh) (single-command reproduction on stock `v0.1.20` KVM)

---

## Summary

When a new microVM (`M_fork`) is created from a captured Point (`Machine.Create` with `start.from = FromPoint`), `virtax-init` updates `/sys/kernel/virtax/restored` (e.g. `1 point`) and receives the new forked machine ID in `BeginRequest.machine`, **but any already-running guest service (`[[cluster.guest_services]]`) continues holding the parent VM's `machine` ID (`M_parent`) permanently**:

1. If the guest service's `config` string is unchanged between parent and fork, `Services::keep_from` (`guest/init/src/services.rs:180-192`) sees `*current != order` as `false` and never calls `virtax.init.Guest/Configure` on the forked VM.
2. Even if an operator mutates the service's `config` on the forked VM via `virtax.control.inside.Inside/Services`, `Keeper::watch` (`guest/init/src/services.rs:488`) passes the immutable `self.machine` string captured when the parent VM first booted (`services.rs:196`) — so `Guest.Configure` **still delivers `M_parent` instead of `M_fork`**.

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

Inside `Services::keep_from` (`guest/init/src/services.rs:180-192`), guest services that were already running when the parent VM's Point was captured remain alive in `kept` inside the restored memory image:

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
    // Keeper { machine: machine.to_owned(), ... } is only constructed on initial spawn (line 196).
}
```

Two compounding defects occur here:

1. **`Order::Run` omits `machine`:** Because `Order::Run` compares only `config`, identical configs across `M_parent` and `M_fork` make `*current != order` evaluate to `false`. `Keeper::watch` never wakes and `virtax.init.Guest/Configure` is skipped before `HOOK_AFTER_START_FROM_POINT`.
2. **`Keeper.machine` is never updated:** Inside `Keeper::watch` (`guest/init/src/services.rs:468-515`), `configure(&self.places, &self.name, &self.machine, &config, why)` (`services.rs:488`) always reads `self.machine` set at initial spawn on `M_parent`. Mutating `config` via `Inside.Services` wakes `Keeper::watch`, yet still passes `M_parent` as `ConfigureRequest.machine`.

---

## Impact

- **Broken `Hosted/WhoIs` authentication for every forked VM:** A guest service pushing readiness beacons or telemetry to a `[[cluster.host_services]]` endpoint includes `ConfigureRequest.machine` (`M_parent`), while the host service resolves the TCP peer's real identity via `virtax.cluster.Hosted/WhoIs(peer_ip)` (`M_fork`). Strict caller verification rejects every legitimate `FromPoint` fork (`M_parent != M_fork` -> `403 Forbidden`).
- **Stale per-VM identity in logs, metrics, and leases:** Guest daemons that cache `ConfigureRequest.machine` for distributed lock ownership, metric labels, or per-VM certificate requests collide with the parent VM's identity across all forked clones.
- **No `Inside.Services` workaround:** Pushing a fresh config to the forked VM after boot triggers `WHY_CONFIG_CHANGED` with the stale parent `machine` ID still attached.

---

## 1-Command Reproduction (Stock Virtax `v0.1.20` KVM)

Run on any Linux `x86_64` host (`kernel >= 6.17`, `/dev/kvm`, Docker, Go, `jq`):

```bash
./infra/repro-upstream-fork-keeper.sh
```

If a stock `v0.1.20` cluster with `sluice-hostd` and `sluice-guestd` is already running (for example after `./infra/run-kvm-proofs.sh`):

```bash
SKIP_VIRTAX_UP=1 ./infra/repro-upstream-fork-keeper.sh
```

### What the Reproducer Does

1. Bootstraps stock `boxd-sh/virtax v0.1.20` (unpatched release binaries, SHA-256 verified) with:
   - Host service `sluice-hostd` (`10.64.255.205:7490`) exposing `/v1/probe` (`Hosted/WhoIs` -> `Hosted/Call` -> `sluice.probe.Probe/Status`) and `/v1/ready` (verifies `claimed_machine == Hosted/WhoIs(peer_ip).id`, rejecting mismatches with HTTP `403`).
   - Guest service `sluice-guestd` (`hooks = ["before-capture", "after-start-from-point", "after-wake"]`) caching `ConfigureRequest.machine` and returning it in `sluice.probe.Probe/Status`.
2. Creates parent microVM `M_parent` with `UsesService { service: "sluice-guestd", config: ... }` and verifies:
   - `Probe/Status.machine_id == M_parent`
   - `POST /v1/ready` with `claimed_machine = M_parent` passes `Hosted/WhoIs` (`verified: true`).
3. Waits 3s post-boot settle, captures Point `P` (`vx machine capture M_parent`), copies `P.disks[0].disk`, and forks child VM `M_fork` via `vx machine create <disk_copy> --point <P> --wait`.
4. Queries `M_fork` directly:
   - `/sys/kernel/virtax/restored` inside `M_fork` advances (`seq >= 1`, `why = "point"`).
   - `GET /v1/probe` (via `Hosted/WhoIs(M_fork_ip)` -> `Hosted/Call(M_fork, "sluice-guestd", "/sluice.probe.Probe/Status")`) returns **`machine_id == M_parent`** despite `hook_count` incrementing from `HOOK_AFTER_START_FROM_POINT`.
   - `POST /v1/ready` from `M_fork` using its guest service's reported ID (`M_parent`) is rejected with **`HTTP 403 {"verified": false, "error": "spoofed_machine_id", "claimed": "<M_parent>", "actual": "<M_fork>"}`**.
5. Calls `virtax.control.inside.Inside/Services` on `M_fork` with a modified `config` JSON (`probe_timeout_ms: 45`) to force `Keeper::watch` to invoke `Guest.Configure(WHY_CONFIG_CHANGED)`, then queries `GET /v1/probe` again:
   - **`machine_id` STILL equals `M_parent`**, proving `Keeper.machine` itself was never updated.
6. Writes the complete live-KVM JSON evidence bundle to `results/upstream-bug-repro.json`.

### Expected vs. Actual Behavior

| Check on Forked VM `M_fork` | Expected | Actual on Stock `v0.1.20` |
|---|---|---|
| `/sys/kernel/virtax/restored` | `seq >= 1`, `why = "point"` | `seq >= 1`, `why = "point"` (correct) |
| `Guest.Configure` invoked before `HOOK_AFTER_START_FROM_POINT` | Yes, with `ConfigureRequest.machine == M_fork` | **Skipped** when `config` is unchanged |
| `Probe/Status.machine_id` after `FromPoint` fork | `M_fork` | **`M_parent`** (stale parent ID) |
| `POST /v1/ready` verified against `Hosted/WhoIs(M_fork_ip)` | `verified: true` (`M_fork == M_fork`) | **HTTP `403` `spoofed_machine_id`** (`claimed: M_parent`, `actual: M_fork`) |
| `Probe/Status.machine_id` after `Inside.Services` config change | `M_fork` | **`M_parent`** (`Keeper.machine` never updated) |

### Output Artifact Schema (`results/upstream-bug-repro.json`)

Running `./infra/repro-upstream-fork-keeper.sh` on a Linux KVM host emits live measurements strictly from the run (no synthetic placeholders):

- `bug_reproduced`: `true` when parent matches, fork retains `M_parent`, and `Hosted/WhoIs` rejects with `403`.
- `parent_vm`: `{ machine_id, overlay_ip, restored_sysfs, guest_service_probe, hostd_ready_response, configured_matches_actual }`.
- `golden_point_id`: captured Point ID `pnt_*`.
- `forked_vm.before_config_mutation`: `{ guest_service_reported_machine_id, expected_machine_id, stale_parent_id_persisted, guest_service_probe, hostd_whois_ready_response, hostd_rejected_with_403_spoof }`.
- `forked_vm.after_inside_services_config_mutation`: `{ rpc_succeeded, guest_service_reported_machine_id, expected_machine_id, stale_parent_id_still_persisted, guest_service_probe }`.

---

## Proposed Fix

### 1. Carry `machine` Inside `Order::Run` and Update `Keeper.machine` (`guest/init/src/services.rs`)

Include `machine: String` in `Order::Run` so `Services::keep_from` detects identity changes across `FromPoint` forks even when `config` is byte-identical, updates `self.machine` in `Keeper::watch`, and synchronously completes `Guest.Configure` **before** `virtax-init` dispatches `HOOK_AFTER_START_FROM_POINT`:

```rust
#[derive(Clone, PartialEq, Eq)]
enum Order {
    Run { config: String, machine: String },
    Stop,
}
```

In `Services::keep_from`:

```rust
for service in wanted {
    let order = Order::Run {
        config: config_text(service),
        machine: machine.to_owned(),
    };
    if let Some(known) = kept.get(&service.service) {
        known.orders.send_if_modified(|current| {
            let changed = *current != order;
            *current = order.clone();
            changed
        });
        continue;
    }
    // ...
}
```

In `Keeper::watch`:

```rust
Order::Run { config, machine } => {
    let machine_changed = self.machine != machine;
    if machine_changed {
        self.machine = machine;
    }
    let why = if !configured_once {
        Why::Started
    } else if machine_changed {
        Why::Restored // or Why::ConfigChanged if keeping wire enum unchanged
    } else {
        Why::ConfigChanged
    };
    configure(&self.places, &self.name, &self.machine, &config, why).await;
}
```

### 2. Optional Proto Addition (`guest/init/proto/virtax/init/guest.proto`)

Optionally add a backward-compatible `Why` enum variant (matching Proposal C in [`docs/UPSTREAM_RFC.md`](UPSTREAM_RFC.md)):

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

1. **Unit test in `guest/init/src/services.rs`:** Call `Services::keep_from` with `(config="{}", machine="mch_parent")`, then call `Services::keep_from` again with `(config="{}", machine="mch_fork")`; assert a second `Guest.Configure` RPC fires with `ConfigureRequest.machine == "mch_fork"` before `Told(HOOK_AFTER_START_FROM_POINT)` returns.
2. **Unit test for config mutation after fork:** Call `Services::keep_from` with `(config="{\"a\":1}", machine="mch_fork")` and verify `ConfigureRequest.machine == "mch_fork"`.
3. **KVM integration test:** Run `./infra/repro-upstream-fork-keeper.sh` and assert `forked_vm.before_config_mutation.guest_service_reported_machine_id == forked_vm.actual_machine_id` (`bug_reproduced == false` once fixed).

---

## Workaround on Unpatched Stock Virtax `v0.1.20`

Until `virtax-init` ships this fix, a `[[cluster.host_services]]` daemon receiving guest beacons from `FromPoint` clones must treat `virtax.cluster.Hosted/WhoIs(peer_ipv4).id` as the sole authoritative machine identity when a forked guest service presents its parent Point's machine ID (`restored_seq >= 1 && restored_why == "point"`), while continuing to reject cross-VM spoofing (`claimed_machine` belonging to an unrelated live VM) with `403 Forbidden`.
