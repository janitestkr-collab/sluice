import { describe, expect, it } from 'vitest';
import { LIVE_KVM_EVIDENCE } from '../data/liveEvidence';
import {
  formatProvenanceBadge,
  getDefaultFixtureBundle,
  getDefaultReceiptBundle,
  MAX_RECEIPT_FILE_BYTES,
  parseReceiptJson,
  sanitizeExportFilename,
} from '../lib/receiptLoader';
import { PROOF_SCHEMA_VERSION, type ProofReport } from '../types/sluice';

describe('receiptLoader', () => {
  it('binds verbatim Run #51893274661 live-KVM receipts with exact 50 cutover ticks, P2 CoW, and 11-entry SHA256 manifest', () => {
    const bundle = getDefaultReceiptBundle();
    expect(bundle.provenance).toBe('kvm_receipt');
    expect(bundle.schema_version).toBe(PROOF_SCHEMA_VERSION);
    expect(bundle.virtaxVersion).toBe('v0.1.20');
    expect(bundle.environment.kernel_release).toBe('7.0.0-1024-azure');
    expect(bundle.environment.gha_run_id).toBe('51893274661');
    expect(bundle.environment.commit_sha).toMatch(/^47809f5/);
    expect(formatProvenanceBadge(bundle)).toBe('Verified KVM · Run #51893274661');

    // Exact P1 50-bar continuity strip
    expect(bundle.cutover.rollingCutovers).toBe(50);
    expect(bundle.cutover.continuityTicks).toHaveLength(50);
    expect(bundle.cutover.continuityTicks.filter((t) => t.stockDropped)).toHaveLength(2);
    expect(bundle.cutover.continuityTicks.filter((t) => t.sluiceDropped)).toHaveLength(0);

    // Exact P2 burst & CoW metrics
    expect(bundle.burst.p50WarmForkMs).toBe(178.56);
    expect(bundle.burst.p50ColdOciMs).toBe(1255.4);
    expect(bundle.burst.speedupFactor).toBe(7.0);
    expect(bundle.cow.rows).toHaveLength(bundle.cow.replicaCount);
    expect(bundle.cow.logicalCommittedMiB).toBe(1280);
    expect(bundle.cow.physicalHeldMiB).toBe(165);
    expect(bundle.cow.sharedPct).toBe(78.1);
    const committedSum = bundle.cow.rows.reduce((sum, r) => sum + r.committedMiB, 0);
    expect(committedSum).toBe(bundle.cow.logicalCommittedMiB);

    // Typed liveEvidence parity (including honest dry-run source mutants and P6 end-to-end timings)
    expect(LIVE_KVM_EVIDENCE.ebpfRst.stockKernelRstFrames).toBe(40);
    expect(LIVE_KVM_EVIDENCE.ebpfRst.sluiceKernelRstFrames).toBe(0);
    expect(LIVE_KVM_EVIDENCE.p6Nginx.fastRequestsOk).toBe(199414);
    expect(LIVE_KVM_EVIDENCE.p6Nginx.cowSharedPct).toBe(89.5);
    expect(LIVE_KVM_EVIDENCE.p6Nginx.p50WarmForkMs).toBe(1167);
    expect(LIVE_KVM_EVIDENCE.p6Nginx.coldOciNginxMs).toBe(1123);
    expect(LIVE_KVM_EVIDENCE.formalAndBug.modelCheck.distinctStates).toBe(189545);
    expect(LIVE_KVM_EVIDENCE.formalAndBug.sourceMutants.mode).toBe('dry_run');
    expect(LIVE_KVM_EVIDENCE.formalAndBug.sourceMutants.valid).toBe(18);
    expect(LIVE_KVM_EVIDENCE.formalAndBug.sourceMutants.total).toBe(18);
    expect(LIVE_KVM_EVIDENCE.formalAndBug.sourceMutants.allValid).toBe(true);
    expect('killed' in LIVE_KVM_EVIDENCE.formalAndBug.sourceMutants).toBe(false);
    expect(LIVE_KVM_EVIDENCE.formalAndBug.modelCheck.structuralMutantsKilled).toBe(24);
    expect(LIVE_KVM_EVIDENCE.formalAndBug.upstreamBugRepro.whoisRejectStatus).toBe(403);
    expect(LIVE_KVM_EVIDENCE.sha256Manifest).toHaveLength(11);
  });

  it('preserves exact P2 warm-fork latency and 78.1% CoW physical savings on rawProof export -> reimport round-trip', () => {
    const bundle = getDefaultReceiptBundle();
    expect(bundle.rawProof).toBeDefined();
    const reimported = parseReceiptJson(JSON.stringify(bundle.rawProof));
    expect(reimported.ok).toBe(true);
    expect(reimported.bundle?.provenance).toBe('kvm_receipt');
    expect(reimported.bundle?.burst.p50WarmForkMs).toBe(178.56);
    expect(reimported.bundle?.burst.p50ColdOciMs).toBe(1255.4);
    expect(reimported.bundle?.burst.speedupFactor).toBe(7.0);
    expect(reimported.bundle?.cow.sharedPct).toBe(78.1);
    expect(reimported.bundle?.cow.physicalHeldMiB).toBe(165);
    expect(reimported.bundle?.cow.logicalCommittedMiB).toBe(1280);
    expect(reimported.bundle?.cow.singleVmInMemoryDeltaMiB).toBe(151);
  });

  it('normalizes Rust receipt-bundle.json committedMib/heldMib casing and retains Pre-KVM badge only for uploaded fixtures', () => {
    const legacyFixture = getDefaultFixtureBundle();
    legacyFixture.provenance = 'pre_kvm_fixture';
    delete legacyFixture.environment.gha_run_id;
    expect(formatProvenanceBadge(legacyFixture)).toBe('Pre-KVM fixture');

    const rustCased = JSON.parse(JSON.stringify(getDefaultReceiptBundle()));
    rustCased.cow.rows = rustCased.cow.rows.map(
      (r: { machineId: string; committedMiB: number; heldMiB: number; sharedPct: number }) => ({
        machineId: r.machineId,
        committedMib: r.committedMiB,
        heldMib: r.heldMiB,
        sharedPct: r.sharedPct,
      }),
    );
    const parsed = parseReceiptJson(JSON.stringify(rustCased));
    expect(parsed.ok).toBe(true);
    expect(parsed.bundle?.cow.rows[0].committedMiB).toBe(256);
    expect(parsed.bundle?.cow.rows[0].heldMiB).toBe(3);
  });

  it('ingests a verbatim GitHub Actions KVM sluice.proof.v1 ProofReport and upgrades provenance', () => {
    const kvmProof: ProofReport = {
      schema_version: PROOF_SCHEMA_VERSION,
      suite: 'p1-p5-kvm',
      passed: true,
      generated_at_rfc3339: '2026-12-25T05:00:00Z',
      environment: {
        virtax_version: '0.1.20',
        kernel_release: '7.0.0-1024-azure',
        cpu_count: 4,
        memory_bytes: 17179869184,
        commit_sha: '191d9f6abcdef',
        gha_run_id: '1234567890',
      },
      summary: {
        service: 'payments-grpc',
        p50_warm_fork_ms: 198,
        p50_cold_oci_ms: 1290,
        dropped_requests: 0,
      },
      checks: [
        {
          name: 'DirectOverlay h2c + WS zero drops',
          passed: true,
          observed: { drops: 0 },
          expected: { drops: 0 },
        },
      ],
      cow_snapshots: [
        {
          abi_version: 2,
          captured_at_ms: 1766640000000,
          in_memory_bytes: 512 * 1024 * 1024,
          put_away_bytes: 0,
          room_bytes: 8 * 1024 * 1024 * 1024,
          layers: 4,
          regions_total: 2,
          regions: [
            {
              region: 'r1',
              own_layer: 'l1',
              memory: 'virtax-mch_green_01',
              machine_id: 'mch_green_01',
              size_bytes: 512 * 1024 * 1024,
              held_bytes: 256 * 1024 * 1024,
              away_bytes: 0,
              taken: true,
              mapped: true,
            },
            {
              region: 'r2',
              own_layer: 'l2',
              memory: 'virtax-mch_burst_01',
              machine_id: 'mch_burst_01',
              size_bytes: 512 * 1024 * 1024,
              held_bytes: 100 * 1024 * 1024,
              away_bytes: 0,
              taken: true,
              mapped: true,
            },
          ],
        },
      ],
      drops_snapshots: [],
      events: [
        {
          seq: 1,
          timestamp_ms: 1766640000100,
          service: 'payments-grpc',
          kind: 'cutover_drained',
          machine_id: 'mch_blue_01',
          detail: { dropped: 0 },
        },
      ],
    };

    const parsed = parseReceiptJson(JSON.stringify(kvmProof));
    expect(parsed.ok).toBe(true);
    expect(parsed.bundle?.provenance).toBe('kvm_receipt');
    expect(parsed.bundle?.burst.p50WarmForkMs).toBe(198);
    expect(parsed.bundle?.cow.rows).toHaveLength(2);
    expect(parsed.bundle?.cow.replicaCount).toBe(2);
    expect(parsed.bundle?.cutover.initialReceipts[0].tag).toBe('DRAIN');
  });

  it('rejects unrecognized JSON payloads with a clear error', () => {
    const res = parseReceiptJson('{"foo":"bar"}');
    expect(res.ok).toBe(false);
    expect(res.error).toContain('Unrecognized receipt format');
  });

  it('round-trips a valid WorkbenchBundle and rejects malformed Path 1 and Path 2 receipts', () => {
    const validBundle = getDefaultFixtureBundle();
    const ok = parseReceiptJson(JSON.stringify(validBundle));
    expect(ok.ok).toBe(true);
    expect(ok.bundle?.service).toBe(validBundle.service);

    // Exact SEC-14 PoC: sparse Path 2 bundle that previously crashed createInitialCutoverState
    const sparsePath2 = parseReceiptJson(
      JSON.stringify({
        provenance: 'kvm_receipt',
        cutover: {},
        burst: {},
        cow: {},
        verification: [],
      }),
    );
    expect(sparsePath2.ok).toBe(false);
    expect(sparsePath2.error).toContain('Invalid WorkbenchBundle receipt');

    // Malformed Path 1 ProofReport missing cow_snapshots / events / summary / environment fields
    const malformedPath1 = parseReceiptJson(
      JSON.stringify({
        schema_version: PROOF_SCHEMA_VERSION,
        suite: 'p1-p5-kvm',
        passed: true,
        generated_at_rfc3339: '2026-12-25T05:00:00Z',
        environment: { kernel_release: '7.0.0' },
        checks: [],
      }),
    );
    expect(malformedPath1.ok).toBe(false);
    expect(malformedPath1.error).toContain('Invalid sluice.proof.v1 receipt');

    // Path 1 with non-array cow_snapshots / events
    const badArraysPath1 = parseReceiptJson(
      JSON.stringify({
        schema_version: PROOF_SCHEMA_VERSION,
        suite: 'p1-p5-kvm',
        passed: true,
        generated_at_rfc3339: '2026-12-25T05:00:00Z',
        environment: {
          virtax_version: '0.1.20',
          kernel_release: '7.0.0',
          cpu_count: 4,
          memory_bytes: 1024,
          commit_sha: 'abcdef12',
        },
        summary: {},
        checks: [],
        cow_snapshots: 'not-an-array',
        events: [],
      }),
    );
    expect(badArraysPath1.ok).toBe(false);
    expect(badArraysPath1.error).toContain('cow_snapshots');
  });

  it('rejects receipt payloads exceeding 5 MiB and sanitizes export filenames', () => {
    const oversized = 'a'.repeat(MAX_RECEIPT_FILE_BYTES + 1);
    const directRes = parseReceiptJson(oversized);
    expect(directRes.ok).toBe(false);
    expect(directRes.error).toContain('5 MiB');

    expect(sanitizeExportFilename('payments-grpc')).toBe('sluice-receipt-payments-grpc.json');
    expect(sanitizeExportFilename('../../etc/passwd?x=1')).toBe('sluice-receipt-etc_passwd_x_1.json');
    expect(sanitizeExportFilename('   ')).toBe('sluice-receipt-service.json');
  });
});
