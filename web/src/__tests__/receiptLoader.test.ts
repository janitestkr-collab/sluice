import { describe, expect, it } from 'vitest';
import {
  getDefaultFixtureBundle,
  MAX_RECEIPT_FILE_BYTES,
  parseReceiptJson,
  sanitizeExportFilename,
} from '../lib/receiptLoader';
import { PROOF_SCHEMA_VERSION, type ProofReport } from '../types/sluice';

describe('receiptLoader', () => {
  it('labels bundled default telemetry honestly with exact 50 cutover ticks and reconciled 6-replica CoW math', () => {
    const bundle = getDefaultFixtureBundle();
    expect(bundle.provenance).toBe('pre_kvm_fixture');
    expect(bundle.schema_version).toBe(PROOF_SCHEMA_VERSION);
    expect(bundle.environment.kernel_release).toBe('7.0.0-1024-azure-pending-kvm');
    expect(bundle.cutover.continuityTicks).toHaveLength(50);
    expect(bundle.cutover.continuityTicks.filter((t) => t.stockDropped)).toHaveLength(47);
    expect(bundle.cutover.continuityTicks.filter((t) => t.sluiceDropped)).toHaveLength(0);

    // CoW table math parity
    expect(bundle.cow.rows).toHaveLength(bundle.cow.replicaCount);
    const committedSum = bundle.cow.rows.reduce((sum, r) => sum + r.committedMiB, 0);
    const heldSum = bundle.cow.rows.reduce((sum, r) => sum + r.heldMiB, 0);
    expect(committedSum).toBe(bundle.cow.logicalCommittedMiB);
    expect(heldSum).toBe(bundle.cow.physicalHeldMiB);
    const expectedShared = Number((((committedSum - heldSum) / committedSum) * 100).toFixed(1));
    expect(bundle.cow.sharedPct).toBe(expectedShared);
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
