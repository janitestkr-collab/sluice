import { describe, expect, it } from 'vitest';
import {
  createInitialCutoverState,
  switchRoutingEngine,
  triggerBurst300Action,
  triggerCanaryFaultAction,
  triggerCutoverAction,
  triggerHibernateWakeAction,
} from '../lib/cutoverEngine';
import { getDefaultFixtureBundle } from '../lib/receiptLoader';

describe('cutoverEngine', () => {
  const bundle = getDefaultFixtureBundle();

  it('starts on v2 100% from Run #51893274661 receipt and performs Sluice hitless cutover to v1 with zero dropped streams', () => {
    const initial = createInitialCutoverState(bundle);
    expect(initial.activeRevision).toBe('v2');
    expect(initial.v1Weight).toBe(0);
    expect(initial.v2Weight).toBe(100);
    expect(initial.cliCommand).toBe('sluice cutover payments-grpc --to v1');

    const next = triggerCutoverAction(initial, 'payments-grpc');
    expect(next.activeRevision).toBe('v1');
    expect(next.v1Weight).toBe(100);
    expect(next.v2Weight).toBe(0);
    expect(next.sluiceDroppedStreams).toBe(0);
    expect(next.rollingCutovers).toBe(initial.rollingCutovers + 1);
    expect(next.receipts.some((r) => r.tag === 'ARC_SWAP')).toBe(true);
    expect(next.cliCommand).toBe('sluice cutover payments-grpc --to v1');
  });

  it('replaces console logs with genuine stock vx port route traces and removes warm forks in Stock mode', () => {
    const initial = createInitialCutoverState(bundle);
    const stock = switchRoutingEngine(initial, 'stock', 'payments-grpc');
    expect(stock.engine).toBe('stock');
    expect(stock.replicas.some((r) => r.isWarmFork)).toBe(false);
    expect(stock.receipts.some((r) => r.tag === 'ARC_SWAP' || r.tag === 'HOLD_GATE' || r.tag === 'DRILL_OK')).toBe(false);
    expect(stock.receipts.some((r) => r.tag === 'VX_ROUTE')).toBe(true);
    expect(stock.cliCommand).toBe('vx port route prt_payments_grpc --to mch_blue_01:net_payments_prod:8080');

    const afterCut = triggerCutoverAction(stock, 'payments-grpc');
    expect(afterCut.stockTcpResets).toBe(initial.stockTcpResets + 1);
    expect(afterCut.receipts.some((r) => r.tag === 'TCP_RST')).toBe(true);
    expect(afterCut.cliCommand).toBe('vx port route prt_payments_grpc --to mch_blue_01:net_payments_prod:8080');

    // Switching back from Stock -> Sluice while activeRevision='v1' pairs mch_a175a7e2... with 178.6 ms
    const backToSluiceV1 = switchRoutingEngine(afterCut, 'sluice', 'payments-grpc');
    const v1WarmFork = backToSluiceV1.replicas.find((r) => r.isWarmFork);
    expect(v1WarmFork?.id).toBe('mch_a175a7e220826efa2b92');
    expect(v1WarmFork?.metricText).toBe('178.6 ms');
  });

  it('absorbs 300 RPS burst via warm forks and emits verified CLI commands for canary and hibernate', () => {
    const initial = createInitialCutoverState(bundle);
    const burst = triggerBurst300Action(initial, 'payments-grpc');
    expect(burst.replicas.length).toBe(4);
    expect(burst.holdGateQueued).toBeGreaterThan(0);
    expect(burst.cliCommand).toContain('sluice bench --url http://127.0.0.1:8080/work');

    const canary = triggerCanaryFaultAction(burst, 'payments-grpc');
    expect(canary.v1Weight).toBe(100);
    expect(canary.v2Weight).toBe(0);
    expect(canary.receipts.some((r) => r.tag === 'SLO_TRIP')).toBe(true);
    expect(canary.cliCommand).toBe('sluice canary payments-grpc --revision v2 --weight 25');

    const wake = triggerHibernateWakeAction(canary, 'payments-grpc');
    expect(wake.replicas.some((r) => r.statusLabel === 'Woken')).toBe(true);
    expect(wake.receipts.some((r) => r.tag === 'HOLD_GATE')).toBe(true);
    expect(wake.cliCommand).toBe('sluice hibernate payments-grpc');
  });
});
