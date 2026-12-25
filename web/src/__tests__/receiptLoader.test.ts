import { describe, expect, it } from 'vitest';
import { getDefaultFixtureBundle, parseReceiptJson } from '../lib/receiptLoader';
import { PROOF_SCHEMA_VERSION, type ProofReport } from '../types/sluice';

describe('receiptLoader', () => {
  it('labels bundled default telemetry honestly as pre_kvm_fixture', () => {
    const bundle = getDefaultFixtureBundle();
    expect(bundle.provenance).toBe('pre_kvm_fixture');
    expect(bundle.schema_version).toBe(PROOF_SCHEMA_VERSION);
    expect(bundle.cutover.continuityTicks).toHaveLength(90);
    expect(bundle.cow.rows).toHaveLength(4);
  });

  it('ingests a verbatim GHA KVM sluice.proof.v1 ProofReport and upgrades provenance', () => {
    const ghaProof: ProofReport = {
      schema_version: PROOF_SCHEMA_VERSION,
      suite: 'p1-p5-kvm',
      passed: true,
      generated_at_rfc3339: '2026-12-25T05:00:00Z',
      environment: {
        virtax_version: '0.1.20',
        kernel_release: '6.8.0-49-generic',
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

    const parsed = parseReceiptJson(JSON.stringify(ghaProof));
    expect(parsed.ok).toBe(true);
    expect(parsed.bundle?.provenance).toBe('kvm_receipt');
    expect(parsed.bundle?.burst.p50WarmForkMs).toBe(198);
    expect(parsed.bundle?.cow.rows).toHaveLength(2);
    expect(parsed.bundle?.cutover.initialReceipts[0].tag).toBe('DRAIN');
  });

  it('rejects unrecognized JSON payloads with a clear error', () => {
    const res = parseReceiptJson('{"foo":"bar"}');
    expect(res.ok).toBe(false);
    expect(res.error).toContain('Unrecognized receipt format');
  });
});
