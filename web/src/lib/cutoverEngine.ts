import type {
  ConsoleReceiptLine,
  ContinuityTick,
  ReplicaRow,
  RoutingEngine,
  WorkbenchBundle,
} from '../types/sluice';

export type CutoverScenario =
  | 'baseline'
  | 'cutover'
  | 'burst_300_rps'
  | 'canary_25_fault'
  | 'hibernate_wake';

export interface LiveCutoverState {
  engine: RoutingEngine;
  activeRevision: 'v1' | 'v2';
  v1Weight: number;
  v2Weight: number;
  holdGateQueued: number;
  scenario: CutoverScenario;
  scenarioLabel: string;
  rollingCutovers: number;
  stockTcpResets: number;
  sluiceDroppedStreams: number;
  replicas: ReplicaRow[];
  continuityTicks: ContinuityTick[];
  receipts: ConsoleReceiptLine[];
  cliCommand: string;
  lastActionSummary: string;
}

function nextClock(seedCount: number): string {
  const baseMs = 14 * 3600 * 1000 + 2 * 60 * 1000 + 11 * 1000 + 301 + seedCount * 43;
  const hh = String(Math.floor(baseMs / 3600000) % 24).padStart(2, '0');
  const mm = String(Math.floor(baseMs / 60000) % 60).padStart(2, '0');
  const ss = String(Math.floor(baseMs / 1000) % 60).padStart(2, '0');
  const ms = String(baseMs % 1000).padStart(3, '0');
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function createInitialCutoverState(bundle: WorkbenchBundle): LiveCutoverState {
  return {
    engine: 'sluice',
    activeRevision: 'v1',
    v1Weight: 0,
    v2Weight: 100,
    holdGateQueued: 0,
    scenario: 'baseline',
    scenarioLabel: 'Hitless cutover ready',
    rollingCutovers: bundle.cutover.rollingCutovers,
    stockTcpResets: bundle.cutover.stockTcpResets,
    sluiceDroppedStreams: bundle.cutover.sluiceDroppedStreams,
    replicas: bundle.cutover.initialReplicas.map((r) => ({ ...r })),
    continuityTicks: bundle.cutover.continuityTicks.map((t) => ({ ...t })),
    receipts: bundle.cutover.initialReceipts.map((r) => ({ ...r })),
    cliCommand: bundle.cutover.cutoverCli,
    lastActionSummary: 'DirectOverlay steady state with 0 dropped streams.',
  };
}

export function switchRoutingEngine(
  prev: LiveCutoverState,
  engine: RoutingEngine,
  serviceName: string,
): LiveCutoverState {
  if (prev.engine === engine) return prev;
  const time = nextClock(prev.receipts.length + 1);

  if (engine === 'stock') {
    const newReceipt: ConsoleReceiptLine = {
      id: `r-eng-${prev.receipts.length + 1}`,
      time,
      tag: 'VX_ROUTE',
      tone: 'crimson',
      message: 'abrupt backend swap (no GOAWAY drain)',
    };
    return {
      ...prev,
      engine: 'stock',
      scenarioLabel: 'Stock vx route comparison active',
      replicas: prev.replicas.map((r) =>
        r.phase === 'draining'
          ? {
              ...r,
              phase: 'faulted',
              statusLabel: 'Reset',
              metricText: '14 streams RST',
              detailText: 'TCP RST on swap',
              barTone: 'crimson',
              barRatio: 0.12,
            }
          : r,
      ),
      receipts: [...prev.receipts.slice(-11), newReceipt],
      cliCommand: `vx route update ${serviceName} --target mch_green_01`,
      lastActionSummary: 'Stock vx route swaps routes without draining active streams.',
    };
  }

  const newReceipt: ConsoleReceiptLine = {
    id: `r-eng-${prev.receipts.length + 1}`,
    time,
    tag: 'ARC_SWAP',
    tone: 'primary',
    message: 'Sluice hitless data plane restored',
  };
  return {
    ...prev,
    engine: 'sluice',
    scenarioLabel: 'Sluice hitless active',
    replicas: prev.replicas.map((r) =>
      r.phase === 'faulted'
        ? {
            ...r,
            phase: 'draining',
            statusLabel: 'Draining',
            metricText: 'in_flight 14 -> 0',
            detailText: 'gRPC GOAWAY',
            barTone: 'amber',
            barRatio: 0.36,
          }
        : r,
    ),
    receipts: [...prev.receipts.slice(-9), newReceipt],
    cliCommand: `sluice cutover ${serviceName} --to rev_${prev.activeRevision}`,
    lastActionSummary: 'Sluice hitless draining and ArcSwap atomic cutover enabled.',
  };
}

export function triggerCutoverAction(
  prev: LiveCutoverState,
  serviceName: string,
): LiveCutoverState {
  const nextRev: 'v1' | 'v2' = prev.activeRevision === 'v2' ? 'v1' : 'v2';
  const prevRev = prev.activeRevision;
  const time1 = nextClock(prev.receipts.length + 1);
  const time2 = nextClock(prev.receipts.length + 2);
  const nextTicks = prev.continuityTicks.slice(1);
  const newTickIndex = (prev.continuityTicks[prev.continuityTicks.length - 1]?.index ?? 89) + 1;

  if (prev.engine === 'stock') {
    const stockResets = prev.stockTcpResets + 1;
    const updatedTicks: ContinuityTick[] = [
      ...nextTicks,
      { index: newTickIndex, stockDropped: true, sluiceDropped: false },
    ];
    return {
      ...prev,
      activeRevision: nextRev,
      v1Weight: nextRev === 'v1' ? 100 : 0,
      v2Weight: nextRev === 'v2' ? 100 : 0,
      holdGateQueued: 0,
      scenario: 'cutover',
      scenarioLabel: `Stock cutover ${prevRev} -> ${nextRev} dropped active streams`,
      rollingCutovers: prev.rollingCutovers + 1,
      stockTcpResets: stockResets,
      replicas: [
        {
          id: nextRev === 'v2' ? 'mch_green_01' : 'mch_blue_01',
          revision: nextRev,
          phase: 'healthy',
          statusLabel: 'Healthy',
          inFlight: 38,
          capacity: 48,
          metricText: 'in_flight 38',
          detailText: 'cold swap active',
          barTone: 'primary',
          barRatio: 0.79,
        },
        {
          id: prevRev === 'v1' ? 'mch_blue_01' : 'mch_green_01',
          revision: prevRev,
          phase: 'faulted',
          statusLabel: 'TCP RST',
          inFlight: 0,
          capacity: 48,
          metricText: '11 streams reset',
          detailText: 'abrupt disconnect',
          barTone: 'crimson',
          barRatio: 0.22,
        },
      ],
      continuityTicks: updatedTicks,
      receipts: [
        ...prev.receipts.slice(-10),
        {
          id: `r-cut-${prev.receipts.length + 1}`,
          time: time1,
          tag: 'VX_ROUTE',
          tone: 'crimson',
          message: `${prevRev}->${nextRev} ungraceful swap`,
        },
        {
          id: `r-cut-${prev.receipts.length + 2}`,
          time: time2,
          tag: 'TCP_RST',
          tone: 'crimson',
          message: `11 in-flight h2c streams dropped`,
        },
      ],
      cliCommand: `vx route update ${serviceName} --to rev_${nextRev}`,
      lastActionSummary: `Stock vx route cutover ${prevRev} to ${nextRev} caused 11 TCP resets.`,
    };
  }

  const updatedTicks: ContinuityTick[] = [
    ...nextTicks,
    { index: newTickIndex, stockDropped: true, sluiceDropped: false },
  ];

  return {
    ...prev,
    activeRevision: nextRev,
    v1Weight: nextRev === 'v1' ? 100 : 0,
    v2Weight: nextRev === 'v2' ? 100 : 0,
    holdGateQueued: 0,
    scenario: 'cutover',
    scenarioLabel: `Hitless cutover ${prevRev} -> ${nextRev} completed`,
    rollingCutovers: prev.rollingCutovers + 1,
    replicas: [
      {
        id: nextRev === 'v2' ? 'mch_green_01' : 'mch_blue_01',
        revision: nextRev,
        phase: 'healthy',
        statusLabel: 'Healthy',
        inFlight: 44,
        capacity: 48,
        metricText: 'in_flight 44',
        detailText: 'CoW 82% shared',
        barTone: 'primary',
        barRatio: 0.92,
      },
      {
        id: prevRev === 'v1' ? 'mch_blue_01' : 'mch_green_01',
        revision: prevRev,
        phase: 'draining',
        statusLabel: 'Draining',
        inFlight: 6,
        capacity: 48,
        metricText: 'in_flight 6 -> 0',
        detailText: 'gRPC GOAWAY',
        barTone: 'amber',
        barRatio: 0.16,
      },
      {
        id: 'mch_burst_02',
        revision: nextRev,
        phase: 'healthy',
        statusLabel: 'Warm fork',
        inFlight: 26,
        capacity: 48,
        metricText: '214 ms',
        detailText: 'restored_seq=2',
        barTone: 'primary',
        barRatio: 0.68,
        isWarmFork: true,
      },
    ],
    continuityTicks: updatedTicks,
    receipts: [
      ...prev.receipts.slice(-8),
      {
        id: `r-cut-${prev.receipts.length + 1}`,
        time: time1,
        tag: 'ARC_SWAP',
        tone: 'primary',
        message: `${prevRev}->${nextRev} atomic 0.4ms`,
      },
      {
        id: `r-cut-${prev.receipts.length + 2}`,
        time: time2,
        tag: 'DRAIN',
        tone: 'primary',
        message: `${prevRev === 'v1' ? 'mch_blue_01' : 'mch_green_01'} 14->0 ok (0 drops)`,
      },
    ],
    cliCommand: `sluice cutover ${serviceName} --to rev_${nextRev}`,
    lastActionSummary: `Hitless ArcSwap cutover ${prevRev} to ${nextRev} completed with 0 dropped streams.`,
  };
}

export function triggerBurst300Action(
  prev: LiveCutoverState,
  serviceName: string,
): LiveCutoverState {
  const t1 = nextClock(prev.receipts.length + 1);
  const t2 = nextClock(prev.receipts.length + 2);

  if (prev.engine === 'stock') {
    return {
      ...prev,
      holdGateQueued: 94,
      scenario: 'burst_300_rps',
      scenarioLabel: '300 RPS burst under cold OCI boot',
      replicas: [
        {
          id: 'mch_green_01',
          revision: prev.activeRevision,
          phase: 'healthy',
          statusLabel: 'Saturated',
          inFlight: 48,
          capacity: 48,
          metricText: 'in_flight 48/48',
          detailText: 'queue overflow',
          barTone: 'crimson',
          barRatio: 1,
        },
        {
          id: 'mch_cold_01',
          revision: prev.activeRevision,
          phase: 'warming',
          statusLabel: 'Cold OCI',
          inFlight: 0,
          capacity: 48,
          metricText: '1,271 ms p50',
          detailText: 'booting rootfs',
          barTone: 'amber',
          barRatio: 0.25,
        },
      ],
      receipts: [
        ...prev.receipts.slice(-10),
        {
          id: `r-burst-${prev.receipts.length + 1}`,
          time: t1,
          tag: 'COLD_OCI',
          tone: 'amber',
          message: '300 RPS spike, cold boot 1271ms',
        },
        {
          id: `r-burst-${prev.receipts.length + 2}`,
          time: t2,
          tag: 'HTTP_503',
          tone: 'crimson',
          message: '19 requests shed before ready',
        },
      ],
      cliCommand: `sluice bench burst ${serviceName} --rps 300 --baseline cold-oci`,
      lastActionSummary: 'Cold OCI baseline saturated at 300 RPS with 1,271 ms p50 fork time.',
    };
  }

  return {
    ...prev,
    holdGateQueued: 12,
    scenario: 'burst_300_rps',
    scenarioLabel: '300 RPS warm-point burst active',
    replicas: [
      {
        id: 'mch_green_01',
        revision: prev.activeRevision,
        phase: 'healthy',
        statusLabel: 'Healthy',
        inFlight: 46,
        capacity: 48,
        metricText: 'in_flight 46',
        detailText: 'CoW 79.2% shared',
        barTone: 'primary',
        barRatio: 0.96,
      },
      {
        id: 'mch_burst_01',
        revision: prev.activeRevision,
        phase: 'healthy',
        statusLabel: 'Warm fork',
        inFlight: 40,
        capacity: 48,
        metricText: '208 ms',
        detailText: 'DiskBank slot 0',
        barTone: 'primary',
        barRatio: 0.84,
        isWarmFork: true,
      },
      {
        id: 'mch_burst_02',
        revision: prev.activeRevision,
        phase: 'healthy',
        statusLabel: 'Warm fork',
        inFlight: 38,
        capacity: 48,
        metricText: '214 ms',
        detailText: 'DiskBank slot 1',
        barTone: 'primary',
        barRatio: 0.79,
        isWarmFork: true,
      },
      {
        id: 'mch_burst_03',
        revision: prev.activeRevision,
        phase: 'healthy',
        statusLabel: 'Warm fork',
        inFlight: 34,
        capacity: 48,
        metricText: '221 ms',
        detailText: 'restored_seq=3',
        barTone: 'primary',
        barRatio: 0.71,
        isWarmFork: true,
      },
    ],
    receipts: [
      ...prev.receipts.slice(-8),
      {
        id: `r-burst-${prev.receipts.length + 1}`,
        time: t1,
        tag: 'HOLD_GATE',
        tone: 'primary',
        message: 'coalesced 12 reqs during DiskBank fork',
      },
      {
        id: `r-burst-${prev.receipts.length + 2}`,
        time: t2,
        tag: 'WHOIS_OK',
        tone: 'primary',
        message: 'mch_burst_01..03 ready p50=214ms (0 drops)',
      },
    ],
    cliCommand: `sluice bench burst ${serviceName} --rps 300 --warm-point`,
    lastActionSummary: '300 RPS burst absorbed via DiskBank warm forks in 214 ms p50 with 0 drops.',
  };
}

export function triggerCanaryFaultAction(
  prev: LiveCutoverState,
  serviceName: string,
): LiveCutoverState {
  const t1 = nextClock(prev.receipts.length + 1);
  const t2 = nextClock(prev.receipts.length + 2);

  if (prev.engine === 'stock') {
    return {
      ...prev,
      v1Weight: 75,
      v2Weight: 25,
      holdGateQueued: 0,
      scenario: 'canary_25_fault',
      scenarioLabel: 'Stock route has no SLO auto-rollback',
      replicas: [
        {
          id: 'mch_blue_01',
          revision: 'v1',
          phase: 'healthy',
          statusLabel: 'Healthy',
          inFlight: 36,
          capacity: 48,
          metricText: 'in_flight 36',
          detailText: '75% traffic',
          barTone: 'primary',
          barRatio: 0.75,
        },
        {
          id: 'mch_canary_v2',
          revision: 'v2',
          phase: 'faulted',
          statusLabel: '25% 5xx',
          inFlight: 18,
          capacity: 48,
          metricText: '5xx ratio 0.25',
          detailText: 'manual rollback needed',
          barTone: 'crimson',
          barRatio: 0.9,
        },
      ],
      receipts: [
        ...prev.receipts.slice(-10),
        {
          id: `r-can-${prev.receipts.length + 1}`,
          time: t1,
          tag: 'CANARY_5XX',
          tone: 'crimson',
          message: 'mch_canary_v2 returning 25% HTTP 500',
        },
        {
          id: `r-can-${prev.receipts.length + 2}`,
          time: t2,
          tag: 'NO_GATE',
          tone: 'crimson',
          message: 'stock vx route keeps serving faulted backend',
        },
      ],
      cliCommand: `vx route inspect ${serviceName}`,
      lastActionSummary: 'Stock vx route continues routing 25% of traffic to faulted canary.',
    };
  }

  return {
    ...prev,
    activeRevision: 'v1',
    v1Weight: 100,
    v2Weight: 0,
    holdGateQueued: 0,
    scenario: 'canary_25_fault',
    scenarioLabel: 'Canary 25% fault tripped SLO auto-rollback in 1.4s',
    replicas: [
      {
        id: 'mch_blue_01',
        revision: 'v1',
        phase: 'healthy',
        statusLabel: 'Restored',
        inFlight: 44,
        capacity: 48,
        metricText: 'in_flight 44',
        detailText: '100% stable traffic',
        barTone: 'primary',
        barRatio: 0.92,
      },
      {
        id: 'mch_canary_v2',
        revision: 'v2',
        phase: 'draining',
        statusLabel: 'Rolled back',
        inFlight: 4,
        capacity: 48,
        metricText: 'in_flight 4 -> 0',
        detailText: 'SLO 0.25 > 0.02',
        barTone: 'amber',
        barRatio: 0.14,
      },
    ],
    receipts: [
      ...prev.receipts.slice(-8),
      {
        id: `r-can-${prev.receipts.length + 1}`,
        time: t1,
        tag: 'SLO_TRIP',
        tone: 'amber',
        message: 'canary 5xx=25% > 2% budget (1.4s)',
      },
      {
        id: `r-can-${prev.receipts.length + 2}`,
        time: t2,
        tag: 'ROLLBACK',
        tone: 'primary',
        message: 'ArcSwap v2->v1 complete, 0 resets',
      },
    ],
    cliCommand: `sluice canary ${serviceName} --fault-rate 0.25 --auto-rollback`,
    lastActionSummary: 'Canary 25% fault tripped SLO window in 1.4s and auto-rolled back with 0 resets.',
  };
}

export function triggerHibernateWakeAction(
  prev: LiveCutoverState,
  serviceName: string,
): LiveCutoverState {
  const t1 = nextClock(prev.receipts.length + 1);
  const t2 = nextClock(prev.receipts.length + 2);

  if (prev.engine === 'stock') {
    return {
      ...prev,
      holdGateQueued: 0,
      scenario: 'hibernate_wake',
      scenarioLabel: 'Stock route returns 502 while machine is stopped',
      replicas: [
        {
          id: 'mch_green_01',
          revision: prev.activeRevision,
          phase: 'hibernated',
          statusLabel: 'Stopped',
          inFlight: 0,
          capacity: 48,
          metricText: '0 active',
          detailText: '502 Bad Gateway',
          barTone: 'crimson',
          barRatio: 0.08,
        },
      ],
      receipts: [
        ...prev.receipts.slice(-10),
        {
          id: `r-wake-${prev.receipts.length + 1}`,
          time: t1,
          tag: 'HTTP_502',
          tone: 'crimson',
          message: 'no HoldGate while machine stopped',
        },
      ],
      cliCommand: `vx machine start mch_green_01 --wait`,
      lastActionSummary: 'Stock vx route fails requests with 502 when idle replicas are stopped.',
    };
  }

  return {
    ...prev,
    holdGateQueued: 1,
    scenario: 'hibernate_wake',
    scenarioLabel: 'HoldGate coalesced wake from frozen Point',
    replicas: [
      {
        id: 'mch_green_01',
        revision: prev.activeRevision,
        phase: 'healthy',
        statusLabel: 'Woken',
        inFlight: 12,
        capacity: 48,
        metricText: '219 ms wake',
        detailText: 'restored_seq=3',
        barTone: 'primary',
        barRatio: 0.56,
        isWarmFork: true,
      },
      {
        id: 'mch_blue_01',
        revision: 'v1',
        phase: 'hibernated',
        statusLabel: 'Hibernated',
        inFlight: 0,
        capacity: 48,
        metricText: '0 MiB active',
        detailText: 'Point pinned',
        barTone: 'muted',
        barRatio: 0.1,
      },
    ],
    receipts: [
      ...prev.receipts.slice(-8),
      {
        id: `r-wake-${prev.receipts.length + 1}`,
        time: t1,
        tag: 'HOLD_GATE',
        tone: 'primary',
        message: '1 request held while waking from Point',
      },
      {
        id: `r-wake-${prev.receipts.length + 2}`,
        time: t2,
        tag: 'WHOIS_OK',
        tone: 'primary',
        message: 'mch_green_01 restored_seq=3 in 219ms',
      },
    ],
    cliCommand: `sluice wake ${serviceName} --hold-timeout-ms 5000`,
    lastActionSummary: 'HoldGate buffered incoming traffic and woke mch_green_01 in 219 ms with 0 drops.',
  };
}
