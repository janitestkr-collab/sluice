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

  it('performs Sluice hitless cutover with zero dropped streams', () => {
    const initial = createInitialCutoverState(bundle);
    const next = triggerCutoverAction(initial, 'payments-grpc');
    expect(next.activeRevision).toBe('v2');
    expect(next.sluiceDroppedStreams).toBe(0);
    expect(next.rollingCutovers).toBe(initial.rollingCutovers + 1);
    expect(next.receipts.some((r) => r.tag === 'ARC_SWAP')).toBe(true);
  });

  it('records TCP resets when switching to Stock vx route and triggering cutover', () => {
    const initial = createInitialCutoverState(bundle);
    const stock = switchRoutingEngine(initial, 'stock', 'payments-grpc');
    expect(stock.engine).toBe('stock');

    const afterCut = triggerCutoverAction(stock, 'payments-grpc');
    expect(afterCut.stockTcpResets).toBe(initial.stockTcpResets + 1);
    expect(afterCut.receipts.some((r) => r.tag === 'TCP_RST')).toBe(true);
  });

  it('absorbs 300 RPS burst via warm forks and handles canary auto-rollback + hibernate wake', () => {
    const initial = createInitialCutoverState(bundle);
    const burst = triggerBurst300Action(initial, 'payments-grpc');
    expect(burst.replicas.length).toBe(4);
    expect(burst.holdGateQueued).toBeGreaterThan(0);

    const canary = triggerCanaryFaultAction(burst, 'payments-grpc');
    expect(canary.v1Weight).toBe(100);
    expect(canary.v2Weight).toBe(0);
    expect(canary.receipts.some((r) => r.tag === 'SLO_TRIP')).toBe(true);

    const wake = triggerHibernateWakeAction(canary, 'payments-grpc');
    expect(wake.replicas.some((r) => r.statusLabel === 'Woken')).toBe(true);
    expect(wake.receipts.some((r) => r.tag === 'HOLD_GATE')).toBe(true);
  });
});
