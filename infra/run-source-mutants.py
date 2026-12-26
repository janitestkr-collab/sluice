#!/usr/bin/env python3
"""Production source-code mutation testing runner for Sluice.

Injects 18 real single-line/surgical semantic bugs directly into production crates
(`crates/sluice-proxy`, `crates/sluice-ctrl`, `crates/sluice-sys`), executes
`cargo test`, verifies every mutant compiles and is killed by a failing runtime
test assertion, and always restores every file to its exact original bytes via
`try/finally` (plus signal handlers).
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional, Sequence


@dataclass(frozen=True)
class SourceMutant:
    code: str
    name: str
    crate: str
    file: str
    invariant: str
    description: str
    target: str
    replacement: str
    test_cmd: List[str]
    allow_timeout_kill: bool = False


SOURCE_MUTANTS: List[SourceMutant] = [
    # -------------------------------------------------------------------------
    # crates/sluice-proxy (6 mutants)
    # -------------------------------------------------------------------------
    SourceMutant(
        code="SM01",
        name="proxy_drain_ignores_active_ws",
        crate="sluice-proxy",
        file="crates/sluice-proxy/src/drain.rs",
        invariant="INV-1",
        description="ReplicaState::is_drained() checks only in_flight == 0, ignoring live WebSockets",
        target="self.in_flight.load(Ordering::SeqCst) == 0 && self.active_ws.load(Ordering::SeqCst) == 0",
        replacement="self.in_flight.load(Ordering::SeqCst) == 0",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-proxy",
            "--test",
            "property_drain_cutover",
            "randomized_10000_iter_drain_cutover_grpc_ws_abort_slo_rollback",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM02",
        name="proxy_admit_draining_replica",
        crate="sluice-proxy",
        file="crates/sluice-proxy/src/drain.rs",
        invariant="INV-2",
        description="ReplicaState::try_acquire_stream() admits requests to Warming/Draining replicas",
        target=(
            "self.in_flight.fetch_add(1, Ordering::SeqCst);\n"
            "        if self.phase() != ReplicaPhase::Healthy {"
        ),
        replacement=(
            "self.in_flight.fetch_add(1, Ordering::SeqCst);\n"
            "        if self.phase() == ReplicaPhase::Quiesced {"
        ),
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-proxy",
            "--test",
            "core_state_machines",
            "drain_waits_for_both_in_flight_and_ws_without_transient_zero",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM03",
        name="proxy_ws_promote_skips_increment",
        crate="sluice-proxy",
        file="crates/sluice-proxy/src/drain.rs",
        invariant="INV-3",
        description="StreamGuard::promote_to_ws() omits incrementing active_ws before StreamGuard drops",
        target="self.replica.active_ws.fetch_add(1, Ordering::SeqCst);",
        replacement="let _ = self.replica.active_ws.load(Ordering::SeqCst);",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-proxy",
            "--test",
            "core_state_machines",
            "drain_waits_for_both_in_flight_and_ws_without_transient_zero",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM04",
        name="proxy_hold_gate_drop_clears_wake_latch",
        crate="sluice-proxy",
        file="crates/sluice-proxy/src/hold_gate.rs",
        invariant="INV-4",
        description="HoldSlotGuard::drop() clears wake_in_flight when the last held caller disconnects early",
        target="let prev = self.gate.held_count.fetch_sub(1, Ordering::AcqRel);",
        replacement=(
            "let prev = self.gate.held_count.fetch_sub(1, Ordering::AcqRel); "
            "if prev == 1 { self.gate.wake_in_flight.store(false, Ordering::Release); }"
        ),
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-proxy",
            "--test",
            "fault_mutations",
            "fault_01_hold_gate_client_cancel_never_clears_wake_in_flight",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM05",
        name="proxy_hold_gate_off_by_one_overflow_cap",
        crate="sluice-proxy",
        file="crates/sluice-proxy/src/hold_gate.rs",
        invariant="INV-6",
        description="HoldGate::wait_until_ready() uses strict > instead of >= for max_held_requests cap",
        target="if cur >= self.max_held_requests {",
        replacement="if cur > self.max_held_requests {",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-proxy",
            "--test",
            "core_state_machines",
            "hold_gate_coalesces_50_way_herd_and_fail_fasts_overflow",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM06",
        name="proxy_slo_ignores_min_samples_floor",
        crate="sluice-proxy",
        file="crates/sluice-proxy/src/slo.rs",
        invariant="SLO",
        description="SloTracker trips before min_samples floor is reached",
        target="if snap.total_samples < self.policy.min_samples {",
        replacement="if snap.total_samples == 0 {",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-proxy",
            "--test",
            "core_state_machines",
            "slo_ring_buffer_rolls_over_10s_and_trips_on_5xx_grpc_and_p99",
            "--",
            "--exact",
        ],
    ),
    # -------------------------------------------------------------------------
    # crates/sluice-ctrl (8 mutants: backend.rs, points.rs, orchestrator.rs)
    # -------------------------------------------------------------------------
    SourceMutant(
        code="SM07",
        name="ctrl_egress_none_encodes_empty_rules_fail_open",
        crate="sluice-ctrl",
        file="crates/sluice-ctrl/src/backend.rs",
        invariant="CTR-1",
        description="to_virtax_egress(EgressPolicy::None) emits fail-open empty Rules([]) instead of Everything(false)",
        target=(
            "EgressPolicy::None => Ok(Egress {\n"
            "            egress: Some(egress::Egress::Everything(false)),\n"
            "        }),"
        ),
        replacement=(
            "EgressPolicy::None => Ok(Egress {\n"
            "            egress: Some(egress::Egress::Rules(Rules { rules: Vec::new() })),\n"
            "        }),"
        ),
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-ctrl",
            "--test",
            "ctrl_invariants",
            "virtax_egress_none_encodes_everything_false_and_wildcard_ports_empty_and_grace_ms_to_secs",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM08",
        name="ctrl_stop_grace_omits_ms_to_secs",
        crate="sluice-ctrl",
        file="crates/sluice-ctrl/src/backend.rs",
        invariant="VIRTAX-ABI",
        description="stop_grace_ms_to_secs() passes raw milliseconds instead of div_ceil(1_000) seconds",
        target="grace_ms.map(|ms| ms.div_ceil(1_000))",
        replacement="grace_ms",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-ctrl",
            "--test",
            "ctrl_invariants",
            "virtax_egress_none_encodes_everything_false_and_wildcard_ports_empty_and_grace_ms_to_secs",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM09",
        name="ctrl_is_machine_settled_ignores_wanted",
        crate="sluice-ctrl",
        file="crates/sluice-ctrl/src/backend.rs",
        invariant="INV-5",
        description="is_machine_settled() ignores wanted phase, permitting WrongPhase RPCs mid-transition",
        target="placed.phase() == target && placed.wanted() == target",
        replacement="placed.phase() == target",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-ctrl",
            "--test",
            "ctrl_invariants",
            "real_virtax_parity_auto_starts_enforces_settled_remove_and_threads_cred_and_guestd",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM10",
        name="ctrl_pool_budget_allows_over_75_percent",
        crate="sluice-ctrl",
        file="crates/sluice-ctrl/src/points.rs",
        invariant="BUDGET",
        description="PoolBudgetGuard::check_capture_budget() ignores max_utilization (75%) cap",
        target="if utilization > self.max_utilization {",
        replacement="if utilization > 1.0 {",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-ctrl",
            "--test",
            "ctrl_invariants",
            "pool_budget_blocks_over_75_percent_and_caps_points_with_unpin_then_remove_and_orphan_gc",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM11",
        name="ctrl_live_memory_shrink_not_rejected",
        crate="sluice-ctrl",
        file="crates/sluice-ctrl/src/points.rs",
        invariant="RESIZE",
        description="PointManager::resize_machine_guarded() permits live memory shrink on Running VMs",
        target="if is_live && req_mem < current_mem {",
        replacement="if false && is_live && req_mem < current_mem {",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-ctrl",
            "--test",
            "ctrl_invariants",
            "live_memory_shrink_rejected_and_fs_write_chunked_at_256kib",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM12",
        name="ctrl_disk_bank_allows_unready_point",
        crate="sluice-ctrl",
        file="crates/sluice-ctrl/src/points.rs",
        invariant="DISKBANK",
        description="DiskBank::replenish_for_point() skips checking point.ready before Disk.Copy",
        target=(
            "pub async fn replenish_for_point(\n"
            "        &self,\n"
            "        service: &str,\n"
            "        point: &Point,\n"
            "        target_size: usize,\n"
            "        backend: &dyn VirtaxControlBackend,\n"
            "    ) -> Result<Vec<String>, CtrlError> {\n"
            "        if !point.ready || point.failed.is_some() {"
        ),
        replacement=(
            "pub async fn replenish_for_point(\n"
            "        &self,\n"
            "        service: &str,\n"
            "        point: &Point,\n"
            "        target_size: usize,\n"
            "        backend: &dyn VirtaxControlBackend,\n"
            "    ) -> Result<Vec<String>, CtrlError> {\n"
            "        if point.failed.is_some() {"
        ),
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-ctrl",
            "--test",
            "ctrl_invariants",
            "disk_bank_refuses_unready_point_and_falls_back_to_inline_copy_on_from_point_reject",
            "--",
            "--exact",
        ],
    ),
    # -------------------------------------------------------------------------
    # crates/sluice-sys (4 mutants)
    # -------------------------------------------------------------------------
    SourceMutant(
        code="SM13",
        name="sys_cow_abi_omits_4096_page_scale",
        crate="sluice-sys",
        file="crates/sluice-sys/src/abi.rs",
        invariant="CTR-2",
        description="build_cow_snapshot() omits * PAGE_SIZE (4096) scaling on Listed.held page counts",
        target="held_bytes: entry.held.saturating_mul(PAGE_SIZE),",
        replacement="held_bytes: entry.held,",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-sys",
            "--test",
            "sys_contracts",
            "abi_parsers_and_cow_snapshot_builder_work_cross_platform",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM14",
        name="sys_abi_version_accepts_v1",
        crate="sluice-sys",
        file="crates/sluice-sys/src/abi.rs",
        invariant="ABI-V2",
        description="parse_abi_version() fails to reject mismatched kernel ABI version (v1 vs v2)",
        target="if parsed != ABI_VERSION {",
        replacement="if parsed == 0 {",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-sys",
            "--test",
            "sys_contracts",
            "abi_parsers_and_cow_snapshot_builder_work_cross_platform",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM15",
        name="sys_hmac_beacon_skips_replay_detection",
        crate="sluice-sys",
        file="crates/sluice-sys/src/beacon.rs",
        invariant="REPLAY",
        description="HmacBeaconAuth::verify() omits nonce replay rejection inside the 60s window",
        target="if !fresh {\n            return Err(SysError::ReplayDetected);\n        }",
        replacement="if false && !fresh {\n            return Err(SysError::ReplayDetected);\n        }",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-sys",
            "--test",
            "sys_contracts",
            "peer_uid_policy_and_hmac_beacon_verification",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM16",
        name="sys_ebpf_cpu_range_ignores_max_cpu_id",
        crate="sluice-sys",
        file="crates/sluice-sys/src/ebpf.rs",
        invariant="EBPF-CPU",
        description="parse_cpu_range_list() takes min instead of max across sparse CPU range segments",
        target="max_cpu_id = Some(max_cpu_id.map_or(part_max, |cur| cur.max(part_max)));",
        replacement="max_cpu_id = Some(max_cpu_id.map_or(part_max, |cur| cur.min(part_max)));",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-sys",
            "--test",
            "sys_contracts",
            "cpu_range_list_and_virtax_drops_per_cpu_aggregation",
            "--",
            "--exact",
        ],
    ),
    # -------------------------------------------------------------------------
    # crates/sluice-ctrl orchestrator.rs (2 mutants: CTR-3 WAL + hibernate drain fence)
    # -------------------------------------------------------------------------
    SourceMutant(
        code="SM17",
        name="ctrl_cutover_stops_old_vm_before_wal_commit",
        crate="sluice-ctrl",
        file="crates/sluice-ctrl/src/orchestrator.rs",
        invariant="CTR-3",
        description="Orchestrator::execute_cutover_to_replicas() defers SQLite WAL upsert_service until AFTER stop_and_remove_machine_settled",
        target=(
            "        self.store.upsert_service(&stored_svc)?;\n"
            "\n"
            "        // Mechanically fenced: old replicas have ALREADY completed drain (in_flight == 0 && active_ws == 0).\n"
            "        let stop_timeout = Duration::from_millis(drain_policy.drain_timeout_ms)\n"
            "            .clamp(Duration::from_secs(10), Duration::from_secs(30));\n"
            "        if stop_old {\n"
            "            for old in &old_replicas_to_stop {\n"
            "                let force = !old.is_drained();\n"
            "                if let Err(err) = stop_and_remove_machine_settled(\n"
            "                    self.backend.as_ref(),\n"
            "                    &old.id,\n"
            "                    force,\n"
            "                    Some(drain_policy.drain_timeout_ms),\n"
            "                    stop_timeout,\n"
            "                )\n"
            "                .await\n"
            "                {\n"
            "                    tracing::warn!(machine_id = %old.id, %err, \"failed to stop/remove replaced cutover replica\");\n"
            "                }\n"
            "                if let Some(Some(boot_disk)) = old_boot_disks.get(&old.id) {\n"
            "                    let _ = self.backend.remove_disk(boot_disk).await;\n"
            "                }\n"
            "                let _ = self.store.delete_replica(&old.id);\n"
            "            }\n"
            "            let mut services = self.lock_services();\n"
            "            if let Some(rt) = services.get_mut(service_name) {\n"
            "                for old in &old_replicas_to_stop {\n"
            "                    rt.replicas.remove(&old.id);\n"
            "                    rt.replica_roles.remove(&old.id);\n"
            "                    rt.replica_origin_points.remove(&old.id);\n"
            "                    rt.replica_boot_disks.remove(&old.id);\n"
            "                }\n"
            "            }\n"
            "        } else {\n"
            "            for old in &old_replicas_to_stop {\n"
            "                let _ = self\n"
            "                    .store\n"
            "                    .update_replica_phase(&old.id, ReplicaPhase::Quiesced);\n"
            "            }\n"
            "        }"
        ),
        replacement=(
            "        // MUTATED (SM17): stop/remove replaced old VMs BEFORE persisting active_revision to SQLite WAL.\n"
            "        let stop_timeout = Duration::from_millis(drain_policy.drain_timeout_ms)\n"
            "            .clamp(Duration::from_secs(10), Duration::from_secs(30));\n"
            "        if stop_old {\n"
            "            for old in &old_replicas_to_stop {\n"
            "                let force = !old.is_drained();\n"
            "                if let Err(err) = stop_and_remove_machine_settled(\n"
            "                    self.backend.as_ref(),\n"
            "                    &old.id,\n"
            "                    force,\n"
            "                    Some(drain_policy.drain_timeout_ms),\n"
            "                    stop_timeout,\n"
            "                )\n"
            "                .await\n"
            "                {\n"
            "                    tracing::warn!(machine_id = %old.id, %err, \"failed to stop/remove replaced cutover replica\");\n"
            "                }\n"
            "                if let Some(Some(boot_disk)) = old_boot_disks.get(&old.id) {\n"
            "                    let _ = self.backend.remove_disk(boot_disk).await;\n"
            "                }\n"
            "                let _ = self.store.delete_replica(&old.id);\n"
            "            }\n"
            "            let mut services = self.lock_services();\n"
            "            if let Some(rt) = services.get_mut(service_name) {\n"
            "                for old in &old_replicas_to_stop {\n"
            "                    rt.replicas.remove(&old.id);\n"
            "                    rt.replica_roles.remove(&old.id);\n"
            "                    rt.replica_origin_points.remove(&old.id);\n"
            "                    rt.replica_boot_disks.remove(&old.id);\n"
            "                }\n"
            "            }\n"
            "        } else {\n"
            "            for old in &old_replicas_to_stop {\n"
            "                let _ = self\n"
            "                    .store\n"
            "                    .update_replica_phase(&old.id, ReplicaPhase::Quiesced);\n"
            "            }\n"
            "        }\n"
            "        self.store.upsert_service(&stored_svc)?;"
        ),
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-ctrl",
            "--test",
            "ctrl_invariants",
            "cutover_commits_wal_before_stopping_old_vm_and_hibernate_timeout_restores_healthy",
            "--",
            "--exact",
        ],
    ),
    SourceMutant(
        code="SM18",
        name="ctrl_hibernate_skips_mechanical_drain_fence",
        crate="sluice-ctrl",
        file="crates/sluice-ctrl/src/orchestrator.rs",
        invariant="INV-1",
        description="Orchestrator::hibernate_service() bypasses rep.drain(drain_policy) mechanical fence before Machine.Hibernate",
        target="match rep.drain(drain_policy).await {",
        replacement="match { let _ = drain_policy; DrainOutcome::Drained { elapsed: Duration::ZERO } } {",
        test_cmd=[
            "cargo",
            "test",
            "-p",
            "sluice-ctrl",
            "--test",
            "ctrl_invariants",
            "hibernate_enforces_mechanical_drain_fence_before_machine_hibernate",
            "--",
            "--exact",
        ],
    ),
]


@dataclass
class MutantRunResult:
    code: str
    name: str
    crate: str
    file: str
    invariant: str
    description: str
    matched_occurrences: int
    compiled: Optional[bool]
    killed: bool
    kill_reason: str
    elapsed_ms: int


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def check_target_files_clean(root: Path, mutants: Sequence[SourceMutant]) -> List[str]:
    unique_files = sorted({m.file for m in mutants})
    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain", "--", *unique_files],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [f"git_status_failed:{exc}"]
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        suffix = f":{detail[0]}" if detail else ""
        return [f"git_status_failed:rc={proc.returncode}{suffix}"]
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def validate_dry_run(root: Path, mutants: Sequence[SourceMutant]) -> List[MutantRunResult]:
    results: List[MutantRunResult] = []
    for m in mutants:
        t0 = time.monotonic()
        path = root / m.file
        if not path.is_file():
            results.append(
                MutantRunResult(
                    code=m.code,
                    name=m.name,
                    crate=m.crate,
                    file=m.file,
                    invariant=m.invariant,
                    description=m.description,
                    matched_occurrences=0,
                    compiled=None,
                    killed=False,
                    kill_reason=f"missing_file:{m.file}",
                    elapsed_ms=int((time.monotonic() - t0) * 1000),
                )
            )
            continue
        text = path.read_bytes().decode("utf-8")
        count = text.count(m.target)
        ok = count == 1 and m.target != m.replacement
        results.append(
            MutantRunResult(
                code=m.code,
                name=m.name,
                crate=m.crate,
                file=m.file,
                invariant=m.invariant,
                description=m.description,
                matched_occurrences=count,
                compiled=None,
                killed=ok,
                kill_reason="dry_run_ok" if ok else f"bad_match_count:{count}",
                elapsed_ms=int((time.monotonic() - t0) * 1000),
            )
        )
    return results


def run_live_mutant(
    root: Path, mutant: SourceMutant, timeout_sec: int
) -> MutantRunResult:
    t0 = time.monotonic()
    path = root / mutant.file
    if not path.is_file():
        return MutantRunResult(
            code=mutant.code,
            name=mutant.name,
            crate=mutant.crate,
            file=mutant.file,
            invariant=mutant.invariant,
            description=mutant.description,
            matched_occurrences=0,
            compiled=False,
            killed=False,
            kill_reason="missing_file",
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )

    original_bytes = path.read_bytes()
    original_text = original_bytes.decode("utf-8")
    count = original_text.count(mutant.target)
    if count != 1:
        return MutantRunResult(
            code=mutant.code,
            name=mutant.name,
            crate=mutant.crate,
            file=mutant.file,
            invariant=mutant.invariant,
            description=mutant.description,
            matched_occurrences=count,
            compiled=False,
            killed=False,
            kill_reason=f"bad_match_count:{count}",
            elapsed_ms=int((time.monotonic() - t0) * 1000),
        )

    mutated_text = original_text.replace(mutant.target, mutant.replacement, 1)
    mutated_bytes = mutated_text.encode("utf-8")

    # Install signal safety net so Ctrl-C / SIGTERM still restores original file bytes.
    # Deliberately do NOT rewind mtime: restoring bytes with a newer mtime ensures Cargo
    # invalidates any artifact compiled from the mutated source.
    def _restore_file() -> None:
        path.write_bytes(original_bytes)

    def _restore_and_exit(signum: int, _frame: object) -> None:
        _restore_file()
        sys.exit(128 + signum)

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, _restore_and_exit)
    signal.signal(signal.SIGTERM, _restore_and_exit)

    compiled = False
    killed = False
    kill_reason = "survived"
    try:
        path.write_bytes(mutated_bytes)

        # 1. Verify the single-line mutation compiles cleanly (no syntax/type errors).
        test_bin = mutant.test_cmd[mutant.test_cmd.index("--test") + 1]
        compile_cmd = [
            "cargo",
            "test",
            "--no-run",
            "-p",
            mutant.crate,
            "--test",
            test_bin,
        ]
        build_proc = subprocess.run(
            compile_cmd,
            cwd=root,
            env=os.environ.copy(),
            capture_output=True,
            text=True,
            timeout=max(timeout_sec, 600),
            check=False,
        )
        if build_proc.returncode != 0:
            compiled = False
            killed = False
            kill_reason = "compile_error_invalid_mutant"
        else:
            compiled = True
            try:
                test_proc = subprocess.run(
                    mutant.test_cmd,
                    cwd=root,
                    env=os.environ.copy(),
                    capture_output=True,
                    text=True,
                    timeout=timeout_sec,
                    check=False,
                )
                if test_proc.returncode != 0:
                    killed = True
                    kill_reason = "killed_by_test"
                else:
                    killed = False
                    kill_reason = "survived"
            except subprocess.TimeoutExpired:
                if mutant.allow_timeout_kill:
                    killed = True
                    kill_reason = "killed_by_test_timeout"
                else:
                    killed = False
                    kill_reason = "test_timeout_unverified"
    except subprocess.TimeoutExpired:
        compiled = False
        killed = False
        kill_reason = "compile_timeout"
    finally:
        _restore_file()
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)

    return MutantRunResult(
        code=mutant.code,
        name=mutant.name,
        crate=mutant.crate,
        file=mutant.file,
        invariant=mutant.invariant,
        description=mutant.description,
        matched_occurrences=count,
        compiled=compiled,
        killed=killed,
        kill_reason=kill_reason,
        elapsed_ms=int((time.monotonic() - t0) * 1000),
    )


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run real single-line source-code mutations against production Sluice crates."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate all mutant target files and exact unique matches without editing files.",
    )
    parser.add_argument(
        "--filter",
        default="",
        help="Comma-separated mutant codes to run (e.g. SM01,SM07). Default: all.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=180,
        help="Per-mutant cargo test timeout in seconds (default: 180).",
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Allow running even if target source files have uncommitted changes.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print JSON report to stdout.",
    )
    parser.add_argument(
        "--out",
        default="",
        help="Optional path to write JSON report (LF line endings).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    root = repo_root()

    selected = list(SOURCE_MUTANTS)
    if args.filter.strip():
        wanted = {tok.strip().upper() for tok in args.filter.split(",") if tok.strip()}
        selected = [m for m in SOURCE_MUTANTS if m.code.upper() in wanted]
        if not selected:
            print(f"error: no mutants matched --filter={args.filter!r}", file=sys.stderr)
            return 2

    if args.dry_run:
        results = validate_dry_run(root, selected)
        passed = all(r.killed for r in results)
        payload = {
            "mode": "dry_run",
            "total_mutants": len(results),
            "valid_mutants": sum(1 for r in results if r.killed),
            "all_valid": passed,
            "mutants": [asdict(r) for r in results],
        }
    else:
        if not args.allow_dirty:
            dirty = check_target_files_clean(root, selected)
            if dirty:
                print(
                    "error: refusing to mutate dirty production source files "
                    "(pass --allow-dirty to override):\n  " + "\n  ".join(dirty),
                    file=sys.stderr,
                )
                return 2
        results = []
        for m in selected:
            res = run_live_mutant(root, m, args.timeout)
            results.append(res)
            if not args.json:
                status = "KILLED" if res.killed else "SURVIVED"
                print(
                    f"[{res.code}] {status:8s} ({res.kill_reason}, {res.elapsed_ms} ms) "
                    f"{res.crate} :: {res.name}",
                    flush=True,
                )
        killed_count = sum(1 for r in results if r.killed)
        passed = killed_count == len(results)
        payload = {
            "mode": "live",
            "total_mutants": len(results),
            "killed_mutants": killed_count,
            "survived_mutants": len(results) - killed_count,
            "kill_rate": (killed_count / len(results)) if results else 0.0,
            "all_killed": passed,
            "mutants": [asdict(r) for r in results],
        }

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes((json.dumps(payload, indent=2) + "\n").encode("utf-8"))

    if args.json:
        print(json.dumps(payload, indent=2))
    elif args.dry_run:
        for r in results:
            tag = "OK" if r.killed else "ERR"
            print(
                f"[{r.code}] {tag:3s} matches={r.matched_occurrences} "
                f"{r.crate} :: {r.file} :: {r.name}"
            )
        print(
            f"dry-run summary: {payload['valid_mutants']}/{payload['total_mutants']} "
            f"source mutants valid"
        )
    else:
        print(
            f"source mutation summary: {payload['killed_mutants']}/{payload['total_mutants']} "
            f"killed (kill_rate={payload['kill_rate']:.1%})"
        )

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
