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

export const MAX_RECEIPT_FILE_BYTES = 5 * 1024 * 1024;

export interface ReceiptLoadResult {
  ok: boolean;
  bundle?: WorkbenchBundle;
  error?: string;
}

export function sanitizeExportFilename(service: string): string {
  const safeService =
    (typeof service === 'string' ? service : '')
      .trim()
      .replace(/[^a-zA-Z0-9._-]/g, '_')
      .replace(/\.{2,}/g, '_')
      .replace(/^[._-]+/, '')
      .slice(0, 64) || 'service';
  return `sluice-receipt-${safeService}.json`;
}

export function getDefaultReceiptBundle(): WorkbenchBundle {
  return structuredClone(defaultBundleJson as WorkbenchBundle);
}

/**
 * Backward-compatible alias returning the default bundled KVM receipt bundle.
 */
export function getDefaultFixtureBundle(): WorkbenchBundle {
  return getDefaultReceiptBundle();
}

export function formatProvenanceBadge(bundle: Pick<WorkbenchBundle, 'provenance' | 'environment'>): string {
  if (bundle.provenance === 'live_cluster') {
    return 'Live sluiced stream';
  }
  if (bundle.provenance === 'kvm_receipt') {
    const runId = bundle.environment.gha_run_id?.trim();
    return runId ? `Verified KVM \u00b7 Run #${runId}` : 'Verified KVM receipt';
  }
  return 'Pre-KVM fixture';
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
    const cowCheck = proof.checks.find(
      (c) =>
        isRecord(c.observed) &&
        (typeof c.observed.physical_savings_pct === 'number' ||
          typeof c.observed.single_vm_in_memory_delta_mib === 'number'),
    );
    const cowObserved = cowCheck && isRecord(cowCheck.observed) ? cowCheck.observed : null;
    const summarySavings =
      typeof proof.summary.physical_savings_pct === 'number'
        ? proof.summary.physical_savings_pct
        : cowObserved && typeof cowObserved.physical_savings_pct === 'number'
          ? cowObserved.physical_savings_pct
          : null;
    const singleVmInMemoryDeltaMiB =
      typeof proof.summary.single_vm_in_memory_delta_mib === 'number'
        ? proof.summary.single_vm_in_memory_delta_mib
        : cowObserved && typeof cowObserved.single_vm_in_memory_delta_mib === 'number'
          ? cowObserved.single_vm_in_memory_delta_mib
          : undefined;
    const logicalSharedPct =
      logicalCommittedMiB > 0
        ? Number(
            (
              ((Math.max(0, logicalCommittedMiB - physicalHeldMiB)) / logicalCommittedMiB) *
              100
            ).toFixed(1),
          )
        : undefined;
    const sharedPct =
      summarySavings !== null
        ? summarySavings
        : logicalSharedPct !== undefined
          ? logicalSharedPct
          : base.cow.sharedPct;

    cowSection = {
      abiVersion: latestCow.abi_version || 2,
      replicaCount: rows.length > 0 ? rows.length : base.cow.replicaCount,
      logicalCommittedMiB,
      physicalHeldMiB,
      sharedPct,
      ...(logicalSharedPct !== undefined ? { logicalSharedPct } : {}),
      ...(singleVmInMemoryDeltaMiB !== undefined ? { singleVmInMemoryDeltaMiB } : {}),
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
      ? 'Loaded pre-KVM fixture receipt bundle.'
      : `Verified ${proof.schema_version} KVM receipt (${proof.environment.virtax_version}, commit ${proof.environment.commit_sha.slice(0, 7)}${proof.environment.gha_run_id ? `, Run #${proof.environment.gha_run_id}` : ''}).`,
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

const VALID_PROVENANCE = new Set(['pre_kvm_fixture', 'kvm_receipt', 'live_cluster']);
const VALID_REPLICA_PHASES = new Set([
  'warming',
  'healthy',
  'draining',
  'quiesced',
  'hibernated',
  'faulted',
]);
const VALID_TONES = new Set(['primary', 'amber', 'crimson']);
const VALID_BAR_TONES = new Set(['primary', 'amber', 'crimson', 'muted']);

function isFiniteNum(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function isOptionalString(value: unknown): boolean {
  return value === undefined || value === null || typeof value === 'string';
}

function validateEnvironment(env: unknown): string | null {
  if (!isRecord(env)) return 'environment must be an object.';
  if (!isNonEmptyString(env.virtax_version)) return 'environment.virtax_version must be a non-empty string.';
  if (typeof env.kernel_release !== 'string') return 'environment.kernel_release must be a string.';
  if (!isFiniteNum(env.cpu_count)) return 'environment.cpu_count must be a finite number.';
  if (!isFiniteNum(env.memory_bytes)) return 'environment.memory_bytes must be a finite number.';
  if (typeof env.commit_sha !== 'string') return 'environment.commit_sha must be a string.';
  if (!isOptionalString(env.gha_run_id)) return 'environment.gha_run_id must be a string if present.';
  return null;
}

function validateProofReport(raw: Record<string, unknown>): string | null {
  if (raw.schema_version !== PROOF_SCHEMA_VERSION) {
    return `schema_version must be "${PROOF_SCHEMA_VERSION}".`;
  }
  if (!isNonEmptyString(raw.suite)) return 'ProofReport.suite must be a non-empty string.';
  if (typeof raw.passed !== 'boolean') return 'ProofReport.passed must be a boolean.';
  if (typeof raw.generated_at_rfc3339 !== 'string') {
    return 'ProofReport.generated_at_rfc3339 must be a string.';
  }
  const envErr = validateEnvironment(raw.environment);
  if (envErr) return `ProofReport.${envErr}`;
  if (!isRecord(raw.summary)) return 'ProofReport.summary must be an object.';

  if (!Array.isArray(raw.checks)) return 'ProofReport.checks must be an array.';
  for (let i = 0; i < raw.checks.length; i += 1) {
    const chk = raw.checks[i];
    if (!isRecord(chk) || typeof chk.name !== 'string' || typeof chk.passed !== 'boolean') {
      return `ProofReport.checks[${i}] must contain string name and boolean passed.`;
    }
    if (!isOptionalString(chk.notes)) {
      return `ProofReport.checks[${i}].notes must be a string if present.`;
    }
  }

  if (!Array.isArray(raw.cow_snapshots)) return 'ProofReport.cow_snapshots must be an array.';
  for (let i = 0; i < raw.cow_snapshots.length; i += 1) {
    const snap = raw.cow_snapshots[i];
    if (
      !isRecord(snap) ||
      !isFiniteNum(snap.abi_version) ||
      !isFiniteNum(snap.in_memory_bytes) ||
      !Array.isArray(snap.regions)
    ) {
      return `ProofReport.cow_snapshots[${i}] is malformed (requires abi_version, in_memory_bytes, regions[]).`;
    }
    for (let j = 0; j < snap.regions.length; j += 1) {
      const reg = snap.regions[j];
      if (
        !isRecord(reg) ||
        typeof reg.memory !== 'string' ||
        !isOptionalString(reg.machine_id) ||
        !isFiniteNum(reg.size_bytes) ||
        !isFiniteNum(reg.held_bytes)
      ) {
        return `ProofReport.cow_snapshots[${i}].regions[${j}] is malformed.`;
      }
    }
  }

  if (raw.drops_snapshots !== undefined && !Array.isArray(raw.drops_snapshots)) {
    return 'ProofReport.drops_snapshots must be an array if present.';
  }

  if (!Array.isArray(raw.events)) return 'ProofReport.events must be an array.';
  for (let i = 0; i < raw.events.length; i += 1) {
    const ev = raw.events[i];
    if (
      !isRecord(ev) ||
      !isFiniteNum(ev.seq) ||
      !isFiniteNum(ev.timestamp_ms) ||
      typeof ev.kind !== 'string' ||
      !isOptionalString(ev.machine_id) ||
      !isOptionalString(ev.revision_id) ||
      (ev.detail !== undefined && !isRecord(ev.detail))
    ) {
      return `ProofReport.events[${i}] is malformed.`;
    }
  }

  return null;
}

function validateWorkbenchBundle(raw: Record<string, unknown>): string | null {
  if (typeof raw.provenance !== 'string' || !VALID_PROVENANCE.has(raw.provenance)) {
    return 'WorkbenchBundle.provenance must be "pre_kvm_fixture", "kvm_receipt", or "live_cluster".';
  }
  if (typeof raw.provenanceNote !== 'string') return 'WorkbenchBundle.provenanceNote must be a string.';
  if (!isNonEmptyString(raw.schema_version)) return 'WorkbenchBundle.schema_version must be a non-empty string.';
  if (!isNonEmptyString(raw.service)) return 'WorkbenchBundle.service must be a non-empty string.';
  if (!isNonEmptyString(raw.virtaxVersion)) return 'WorkbenchBundle.virtaxVersion must be a non-empty string.';
  const envErr = validateEnvironment(raw.environment);
  if (envErr) return `WorkbenchBundle.${envErr}`;

  if (!isRecord(raw.cutover)) return 'WorkbenchBundle.cutover must be an object.';
  const c = raw.cutover;
  if (
    !isFiniteNum(c.rollingCutovers) ||
    !isFiniteNum(c.stockTcpResets) ||
    !isFiniteNum(c.sluiceDroppedStreams) ||
    !isFiniteNum(c.arcSwapLatencyMs) ||
    typeof c.cutoverCli !== 'string'
  ) {
    return 'WorkbenchBundle.cutover is missing required numeric counters or cutoverCli.';
  }
  if (!Array.isArray(c.initialReplicas)) {
    return 'WorkbenchBundle.cutover.initialReplicas must be an array.';
  }
  for (let i = 0; i < c.initialReplicas.length; i += 1) {
    const rep = c.initialReplicas[i];
    if (
      !isRecord(rep) ||
      typeof rep.id !== 'string' ||
      (rep.revision !== 'v1' && rep.revision !== 'v2') ||
      typeof rep.phase !== 'string' ||
      !VALID_REPLICA_PHASES.has(rep.phase) ||
      typeof rep.statusLabel !== 'string' ||
      !isFiniteNum(rep.inFlight) ||
      !isFiniteNum(rep.capacity) ||
      typeof rep.metricText !== 'string' ||
      typeof rep.detailText !== 'string' ||
      typeof rep.barTone !== 'string' ||
      !VALID_BAR_TONES.has(rep.barTone) ||
      !isFiniteNum(rep.barRatio)
    ) {
      return `WorkbenchBundle.cutover.initialReplicas[${i}] is malformed.`;
    }
  }
  if (!Array.isArray(c.continuityTicks)) {
    return 'WorkbenchBundle.cutover.continuityTicks must be an array.';
  }
  for (let i = 0; i < c.continuityTicks.length; i += 1) {
    const tick = c.continuityTicks[i];
    if (
      !isRecord(tick) ||
      !isFiniteNum(tick.index) ||
      typeof tick.stockDropped !== 'boolean' ||
      typeof tick.sluiceDropped !== 'boolean'
    ) {
      return `WorkbenchBundle.cutover.continuityTicks[${i}] is malformed.`;
    }
  }
  if (!Array.isArray(c.initialReceipts)) {
    return 'WorkbenchBundle.cutover.initialReceipts must be an array.';
  }
  for (let i = 0; i < c.initialReceipts.length; i += 1) {
    const line = c.initialReceipts[i];
    if (
      !isRecord(line) ||
      typeof line.id !== 'string' ||
      typeof line.time !== 'string' ||
      typeof line.tag !== 'string' ||
      typeof line.tone !== 'string' ||
      !VALID_TONES.has(line.tone) ||
      typeof line.message !== 'string'
    ) {
      return `WorkbenchBundle.cutover.initialReceipts[${i}] is malformed.`;
    }
  }

  if (!isRecord(raw.burst)) return 'WorkbenchBundle.burst must be an object.';
  const b = raw.burst;
  if (
    !isFiniteNum(b.p50WarmForkMs) ||
    !isFiniteNum(b.p50ColdOciMs) ||
    !isFiniteNum(b.droppedRequests) ||
    !isFiniteNum(b.speedupFactor) ||
    !Array.isArray(b.stepSeries)
  ) {
    return 'WorkbenchBundle.burst is missing required metrics or stepSeries[].';
  }
  for (let i = 0; i < b.stepSeries.length; i += 1) {
    const pt = b.stepSeries[i];
    if (
      !isRecord(pt) ||
      !isFiniteNum(pt.timeSec) ||
      !isFiniteNum(pt.sluiceReplicas) ||
      !isFiniteNum(pt.coldOciReplicas)
    ) {
      return `WorkbenchBundle.burst.stepSeries[${i}] is malformed.`;
    }
  }

  if (!isRecord(raw.cow)) return 'WorkbenchBundle.cow must be an object.';
  const cow = raw.cow;
  if (
    !isFiniteNum(cow.abiVersion) ||
    !isFiniteNum(cow.replicaCount) ||
    !isFiniteNum(cow.logicalCommittedMiB) ||
    !isFiniteNum(cow.physicalHeldMiB) ||
    !isFiniteNum(cow.sharedPct) ||
    !Array.isArray(cow.rows)
  ) {
    return 'WorkbenchBundle.cow is missing required metrics or rows[].';
  }
  for (let i = 0; i < cow.rows.length; i += 1) {
    const row = cow.rows[i];
    if (!isRecord(row) || typeof row.machineId !== 'string' || !isFiniteNum(row.sharedPct)) {
      return `WorkbenchBundle.cow.rows[${i}] is malformed.`;
    }
    const committed = isFiniteNum(row.committedMiB)
      ? row.committedMiB
      : isFiniteNum(row.committedMib)
        ? row.committedMib
        : null;
    const held = isFiniteNum(row.heldMiB)
      ? row.heldMiB
      : isFiniteNum(row.heldMib)
        ? row.heldMib
        : null;
    if (committed === null || held === null) {
      return `WorkbenchBundle.cow.rows[${i}] is malformed.`;
    }
    row.committedMiB = committed;
    row.heldMiB = held;
  }

  if (!Array.isArray(raw.verification)) {
    return 'WorkbenchBundle.verification must be an array.';
  }
  for (let i = 0; i < raw.verification.length; i += 1) {
    const v = raw.verification[i];
    if (
      !isRecord(v) ||
      typeof v.id !== 'string' ||
      typeof v.label !== 'string' ||
      typeof v.badgeText !== 'string' ||
      typeof v.tone !== 'string' ||
      !VALID_TONES.has(v.tone) ||
      typeof v.observed !== 'string' ||
      typeof v.expected !== 'string' ||
      typeof v.notes !== 'string'
    ) {
      return `WorkbenchBundle.verification[${i}] is malformed.`;
    }
  }

  if (
    !isRecord(raw.reproduceCli) ||
    typeof raw.reproduceCli.header !== 'string' ||
    typeof raw.reproduceCli.summaryLine !== 'string' ||
    !Array.isArray(raw.reproduceCli.commands) ||
    !raw.reproduceCli.commands.every((cmd) => typeof cmd === 'string')
  ) {
    return 'WorkbenchBundle.reproduceCli must contain header, summaryLine, and string commands[].';
  }

  if (raw.rawProof !== undefined) {
    if (!isRecord(raw.rawProof)) {
      return 'WorkbenchBundle.rawProof must be an object if present.';
    }
    const rawProofErr = validateProofReport(raw.rawProof);
    if (rawProofErr) return `WorkbenchBundle.rawProof: ${rawProofErr}`;
  }

  return null;
}

/**
 * Parses either a verbatim GHA KVM ProofReport (`sluice.proof.v1`) or a WorkbenchBundle JSON.
 */
export function parseReceiptJson(rawText: string): ReceiptLoadResult {
  if (
    rawText.length > MAX_RECEIPT_FILE_BYTES ||
    new TextEncoder().encode(rawText).byteLength > MAX_RECEIPT_FILE_BYTES
  ) {
    return {
      ok: false,
      error: `Receipt payload exceeds the 5 MiB size limit (${MAX_RECEIPT_FILE_BYTES} bytes).`,
    };
  }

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

  // Path 2: WorkbenchBundle JSON (check before Path 1 because bundles also carry schema_version)
  if (typeof parsed.provenance === 'string') {
    const bundleErr = validateWorkbenchBundle(parsed);
    if (bundleErr) {
      return { ok: false, error: `Invalid WorkbenchBundle receipt: ${bundleErr}` };
    }
    return {
      ok: true,
      bundle: parsed as unknown as WorkbenchBundle,
    };
  }

  // Path 1: Verbatim Rust ProofReport (`sluice.proof.v1`)
  if (parsed.schema_version === PROOF_SCHEMA_VERSION) {
    const proofErr = validateProofReport(parsed);
    if (proofErr) {
      return { ok: false, error: `Invalid sluice.proof.v1 receipt: ${proofErr}` };
    }
    return {
      ok: true,
      bundle: convertProofReportToBundle(parsed as unknown as ProofReport),
    };
  }

  return {
    ok: false,
    error:
      'Unrecognized receipt format. Supply a sluice.proof.v1 ProofReport JSON or a Sluice workbench receipt bundle.',
  };
}
