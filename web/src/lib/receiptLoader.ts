import defaultBundleJson from '../data/receipts.json';
import {
  PROOF_SCHEMA_VERSION,
  type ConsoleReceiptLine,
  type CowTableRow,
  type ProofReport,
  type ReceiptEvent,
  type VerificationItem,
  type WorkbenchBundle,
} from '../types/sluice';

export interface ReceiptLoadResult {
  ok: boolean;
  bundle?: WorkbenchBundle;
  error?: string;
}

export function getDefaultFixtureBundle(): WorkbenchBundle {
  return structuredClone(defaultBundleJson as WorkbenchBundle);
}

function formatReceiptTime(timestampMs: number): string {
  const date = new Date(timestampMs);
  if (Number.isNaN(date.getTime())) {
    return '00:00:00.000';
  }
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const mm = String(date.getUTCMinutes()).padStart(2, '0');
  const ss = String(date.getUTCSeconds()).padStart(2, '0');
  const ms = String(date.getUTCMilliseconds()).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function receiptEventToConsoleLine(ev: ReceiptEvent): ConsoleReceiptLine {
  const tagMap: Record<ReceiptEvent['kind'], { tag: string; tone: ConsoleReceiptLine['tone'] }> = {
    cutover_started: { tag: 'ARC_SWAP', tone: 'primary' },
    cutover_drained: { tag: 'DRAIN', tone: 'primary' },
    burst_fork_triggered: { tag: 'FORK_REQ', tone: 'primary' },
    burst_fork_ready: { tag: 'WHOIS_OK', tone: 'primary' },
    hold_gate_coalesced: { tag: 'HOLD_GATE', tone: 'primary' },
    hold_gate_rejected503: { tag: 'HOLD_503', tone: 'crimson' },
    canary_slo_tripped: { tag: 'SLO_TRIP', tone: 'amber' },
    auto_rollback_complete: { tag: 'ROLLBACK', tone: 'amber' },
    beacon_verified: { tag: 'WHOIS_OK', tone: 'primary' },
    beacon_spoof_rejected403: { tag: 'SPOOF_403', tone: 'crimson' },
    restore_drill_passed: { tag: 'DRILL_OK', tone: 'primary' },
    restore_drill_failed: { tag: 'DRILL_ERR', tone: 'crimson' },
    pool_budget_blocked: { tag: 'POOL_CAP', tone: 'amber' },
    cow_telemetry: { tag: 'COW_IOCTL', tone: 'primary' },
    drops_telemetry: { tag: 'EBPF_DROP', tone: 'primary' },
    reconciled_after_restart: { tag: 'RECONCILE', tone: 'primary' },
  };

  const mapped = tagMap[ev.kind] ?? { tag: 'EVENT', tone: 'primary' as const };
  const detailParts: string[] = [];
  if (ev.machine_id) {
    detailParts.push(ev.machine_id);
  }
  if (ev.revision_id) {
    detailParts.push(ev.revision_id);
  }
  if (ev.detail && typeof ev.detail === 'object') {
    for (const [k, v] of Object.entries(ev.detail)) {
      if (detailParts.length >= 4) break;
      detailParts.push(`${k}=${String(v)}`);
    }
  }

  return {
    id: `ev-${ev.seq}-${ev.timestamp_ms}`,
    time: formatReceiptTime(ev.timestamp_ms),
    tag: mapped.tag,
    tone: mapped.tone,
    message: detailParts.join(' ') || ev.kind,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function toMiB(bytes: number): number {
  return Math.round(bytes / (1024 * 1024));
}

function convertProofReportToBundle(proof: ProofReport): WorkbenchBundle {
  const base = getDefaultFixtureBundle();
  const isFixture =
    proof.environment.commit_sha === 'pre-kvm-fixture' && !proof.environment.gha_run_id;

  const latestCow = proof.cow_snapshots[proof.cow_snapshots.length - 1];
  let cowSection = base.cow;

  if (latestCow) {
    const machineRegions = latestCow.regions.filter((r) => Boolean(r.machine_id));
    const grouped = new Map<string, { size: number; held: number }>();
    for (const reg of machineRegions) {
      const id = reg.machine_id ?? reg.memory;
      const prev = grouped.get(id) ?? { size: 0, held: 0 };
      grouped.set(id, {
        size: prev.size + reg.size_bytes,
        held: prev.held + reg.held_bytes,
      });
    }

    const rows: CowTableRow[] = Array.from(grouped.entries()).map(([machineId, totals]) => {
      const committedMiB = Math.max(1, toMiB(totals.size));
      const heldMiB = toMiB(totals.held);
      const sharedPct =
        totals.size > 0
          ? Number((((totals.size - totals.held) / totals.size) * 100).toFixed(1))
          : 0;
      return { machineId, committedMiB, heldMiB, sharedPct };
    });

    const logicalTotalBytes = Array.from(grouped.values()).reduce((sum, r) => sum + r.size, 0);
    const heldTotalBytes =
      latestCow.in_memory_bytes > 0
        ? latestCow.in_memory_bytes
        : Array.from(grouped.values()).reduce((sum, r) => sum + r.held, 0);

    const logicalCommittedMiB =
      logicalTotalBytes > 0 ? toMiB(logicalTotalBytes) : base.cow.logicalCommittedMiB;
    const physicalHeldMiB = heldTotalBytes > 0 ? toMiB(heldTotalBytes) : base.cow.physicalHeldMiB;
    const sharedPct =
      logicalCommittedMiB > 0
        ? Number(
            (
              ((Math.max(0, logicalCommittedMiB - physicalHeldMiB)) / logicalCommittedMiB) *
              100
            ).toFixed(1),
          )
        : base.cow.sharedPct;

    cowSection = {
      abiVersion: latestCow.abi_version || 2,
      replicaCount: rows.length > 0 ? rows.length : base.cow.replicaCount,
      logicalCommittedMiB,
      physicalHeldMiB,
      sharedPct,
      rows: rows.length > 0 ? rows.slice(0, 6) : base.cow.rows,
    };
  }

  const verification: VerificationItem[] =
    proof.checks.length > 0
      ? proof.checks.slice(0, 6).map((check, idx) => ({
          id: `check-${idx}-${check.name}`,
          label: check.name,
          badgeText: check.passed ? 'Pass' : 'Failed',
          tone: check.passed ? 'primary' : 'crimson',
          observed: JSON.stringify(check.observed),
          expected: JSON.stringify(check.expected),
          notes: check.notes ?? 'Loaded from sluice.proof.v1 receipt.',
        }))
      : base.verification;

  const consoleLines =
    proof.events.length > 0
      ? proof.events.slice(-12).map(receiptEventToConsoleLine)
      : base.cutover.initialReceipts;

  const p50Warm =
    typeof proof.summary.p50_warm_fork_ms === 'number'
      ? proof.summary.p50_warm_fork_ms
      : base.burst.p50WarmForkMs;
  const p50Cold =
    typeof proof.summary.p50_cold_oci_ms === 'number'
      ? proof.summary.p50_cold_oci_ms
      : base.burst.p50ColdOciMs;
  const dropped =
    typeof proof.summary.dropped_requests === 'number'
      ? proof.summary.dropped_requests
      : base.burst.droppedRequests;
  const speedup = p50Warm > 0 ? Number((p50Cold / p50Warm).toFixed(1)) : base.burst.speedupFactor;

  return {
    ...base,
    provenance: isFixture ? 'pre_kvm_fixture' : 'kvm_receipt',
    provenanceNote: isFixture
      ? base.provenanceNote
      : `Loaded verbatim ${proof.schema_version} KVM receipt (${proof.environment.virtax_version}, commit ${proof.environment.commit_sha.slice(0, 8)}${proof.environment.gha_run_id ? `, run ${proof.environment.gha_run_id}` : ''}).`,
    schema_version: proof.schema_version,
    service:
      typeof proof.summary.service === 'string' && proof.summary.service.trim()
        ? proof.summary.service
        : base.service,
    virtaxVersion: proof.environment.virtax_version.startsWith('v')
      ? proof.environment.virtax_version
      : `v${proof.environment.virtax_version}`,
    environment: proof.environment,
    cutover: {
      ...base.cutover,
      initialReceipts: consoleLines,
    },
    burst: {
      ...base.burst,
      p50WarmForkMs: p50Warm,
      p50ColdOciMs: p50Cold,
      droppedRequests: dropped,
      speedupFactor: speedup,
    },
    cow: cowSection,
    verification,
    rawProof: proof,
  };
}

/**
 * Parses either a verbatim GHA KVM ProofReport (`sluice.proof.v1`) or a WorkbenchBundle JSON.
 */
export function parseReceiptJson(rawText: string): ReceiptLoadResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? `Invalid JSON: ${err.message}` : 'Invalid JSON payload',
    };
  }

  if (!isRecord(parsed)) {
    return { ok: false, error: 'Receipt JSON must be a top-level object.' };
  }

  // Path 1: Verbatim Rust ProofReport (`sluice.proof.v1`)
  if (
    parsed.schema_version === PROOF_SCHEMA_VERSION &&
    typeof parsed.suite === 'string' &&
    isRecord(parsed.environment) &&
    Array.isArray(parsed.checks)
  ) {
    return {
      ok: true,
      bundle: convertProofReportToBundle(parsed as unknown as ProofReport),
    };
  }

  // Path 2: WorkbenchBundle JSON
  if (
    typeof parsed.provenance === 'string' &&
    isRecord(parsed.cutover) &&
    isRecord(parsed.burst) &&
    isRecord(parsed.cow) &&
    Array.isArray(parsed.verification)
  ) {
    return {
      ok: true,
      bundle: parsed as unknown as WorkbenchBundle,
    };
  }

  return {
    ok: false,
    error:
      'Unrecognized receipt format. Supply a sluice.proof.v1 ProofReport JSON or a Sluice workbench receipt bundle.',
  };
}
