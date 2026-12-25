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

export interface ServiceCliContext {
  serviceName: string;
  networkId?: string;
  appPort?: number;
}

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

function resolveCtx(target: string | ServiceCliContext): Required<ServiceCliContext> {
  if (typeof target === 'string') {
    return {
      serviceName: target,
      networkId: 'net_payments_prod',
      appPort: 8080,
    };
  }
  return {
    serviceName: target.serviceName,
    networkId: target.networkId ?? 'net_payments_prod',
    appPort: target.appPort ?? 8080,
  };
}

function portIdFor(serviceName: string): string {
  const slug = serviceName.replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_|_$/g, '');
  return `prt_${slug || 'payments'}`;
}

function buildStockBaselineReplicas(activeRevision: 'v1' | 'v2'): ReplicaRow[] {
  const activeId = activeRevision === 'v1' ? 'mch_blue_01' : 'mch_green_01';
  const prevRev: 'v1' | 'v2' = activeRevision === 'v1' ? 'v2' : 'v1';
  const prevId = prevRev === 'v1' ? 'mch_blue_01' : 'mch_green_01';
  return [
    {
      id: activeId,
      revision: activeRevision,
      phase: 'healthy',
      statusLabel: 'Healthy',
      inFlight: 42,
      capacity: 48,
      metricText: 'in_flight 42',
      detailText: 'stateless DNAT',
      barTone: 'primary',
      barRatio: 0.88,
    },
    {
      id: prevId,
      revision: prevRev,
      phase: 'faulted',
      statusLabel: 'TCP RST',
      inFlight: 0,
      capacity: 48,
      metricText: '14 streams RST',
      detailText: 'ungraceful swap',
      barTone: 'crimson',
      barRatio: 0.22,
    },
  ];
}

function buildStockBaselineReceipts(
  activeRevision: 'v1' | 'v2',
  ctx: Required<ServiceCliContext>,
): ConsoleReceiptLine[] {
  const portId = portIdFor(ctx.serviceName);
  const activeId = activeRevision === 'v1' ? 'mch_blue_01' : 'mch_green_01';
  const prevRev: 'v1' | 'v2' = activeRevision === 'v1' ? 'v2' : 'v1';
  const prevId = prevRev === 'v1' ? 'mch_blue_01' : 'mch_green_01';

  return [
    {
      id: 'st-1',
      time: '14:02:10.902',
      tag: 'VX_PORT',
      tone: 'amber',
      message: `${portId} -> ${activeId}:${ctx.networkId}:${ctx.appPort}`,
    },
    {
      id: 'st-2',
      time: '14:02:10.988',
      tag: 'VX_ROUTE',
      tone: 'crimson',
      message: `vx port route swapped ${prevRev}->${activeRevision} (no drain)`,
    },
    {
      id: 'st-3',
      time: '14:02:11.004',
      tag: 'EBPF_DNAT',
      tone: 'crimson',
      message: `edge.rs stateless rewrite to ${activeId}`,
    },
    {
      id: 'st-4',
      time: '14:02:11.011',
      tag: 'TCP_RST',
      tone: 'crimson',
      message: `${prevId} 14 active h2c streams reset`,
    },
    {
      id: 'st-5',
      time: '14:02:11.019',
      tag: 'TCP_RST',
      tone: 'crimson',
      message: `${prevId} 3 WebSocket connections dropped`,
    },
    {
      id: 'st-6',
      time: '14:02:11.062',
      tag: 'HTTP_502',
      tone: 'crimson',
      message: 'keep-alive pinned to old Host snapshot',
    },
    {
      id: 'st-7',
      time: '14:02:11.115',
      tag: 'NO_DRAIN',
      tone: 'amber',
      message: 'stock v0.1.20 has no GOAWAY drain fence',
    },
  ];
}

function buildSluiceSteadyReplicas(activeRevision: 'v1' | 'v2'): ReplicaRow[] {
  const nextRev: 'v1' | 'v2' = activeRevision === 'v1' ? 'v2' : 'v1';
  const activeId = activeRevision === 'v1' ? 'mch_blue_01' : 'mch_green_01';
  const stagedId = nextRev === 'v2' ? 'mch_green_01' : 'mch_blue_01';
  const forkId = activeRevision === 'v1' ? 'mch_burst_01' : 'mch_burst_02';
  const forkMs = activeRevision === 'v1' ? '208 ms' : '214 ms';
  const forkShared = activeRevision === 'v1' ? 'CoW 85.5% shared' : 'CoW 85.9% shared';

  return [
    {
      id: activeId,
      revision: activeRevision,
      phase: 'healthy',
      statusLabel: 'Healthy',
      inFlight: 42,
      capacity: 48,
      metricText: 'in_flight 42',
      detailText: 'CoW 43.8% base',
      barTone: 'primary',
      barRatio: 0.88,
    },
    {
      id: forkId,
      revision: activeRevision,
      phase: 'healthy',
      statusLabel: 'Warm fork',
      inFlight: 28,
      capacity: 48,
      metricText: forkMs,
      detailText: forkShared,
      barTone: 'primary',
      barRatio: 0.58,
      isWarmFork: true,
    },
    {
      id: stagedId,
      revision: nextRev,
      phase: 'warming',
      statusLabel: `Staged ${nextRev}`,
      inFlight: 0,
      capacity: 48,
      metricText: '0 in_flight',
      detailText: `pt_${nextRev}_004 drilled`,
      barTone: 'muted',
      barRatio: 0.12,
    },
  ];
}

function buildSluiceSteadyReceipts(activeRevision: 'v1' | 'v2'): ConsoleReceiptLine[] {
  const nextRev: 'v1' | 'v2' = activeRevision === 'v1' ? 'v2' : 'v1';
  const stagedId = nextRev === 'v2' ? 'mch_green_01' : 'mch_blue_01';
  const forkId = activeRevision === 'v1' ? 'mch_burst_01' : 'mch_burst_02';
  const forkMs = activeRevision === 'v1' ? '208ms' : '214ms';

  return [
    {
      id: 'sl-1',
      time: '14:02:10.812',
      tag: 'HOLD_GATE',
      tone: 'primary',
      message: '0 queued, DirectOverlay armed',
    },
    {
      id: 'sl-2',
      time: '14:02:10.944',
      tag: 'DRILL_OK',
      tone: 'primary',
      message: `pt_${nextRev}_004 dry-boot drill 212ms`,
    },
    {
      id: 'sl-3',
      time: '14:02:11.004',
      tag: 'ARC_SWAP',
      tone: 'primary',
      message: `${activeRevision} 100% active (0.4ms last swap)`,
    },
    {
      id: 'sl-4',
      time: '14:02:11.089',
      tag: 'DRAIN',
      tone: 'primary',
      message: '50/50 rolling cutovers drained (0 drops)',
    },
    {
      id: 'sl-5',
      time: '14:02:11.164',
      tag: 'WHOIS_OK',
      tone: 'primary',
      message: `${forkId} peer verified ${forkMs}`,
    },
    {
      id: 'sl-6',
      time: '14:02:11.218',
      tag: 'WHOIS_OK',
      tone: 'primary',
      message: `${stagedId} ${nextRev} staged ready`,
    },
    {
      id: 'sl-7',
      time: '14:02:11.240',
      tag: 'COW_IOCTL',
      tone: 'primary',
      message: 'ABI v2 79.2% CoW shared (640/3072 MiB)',
    },
    {
      id: 'sl-8',
      time: '14:02:11.275',
      tag: 'POOL_CAP',
      tone: 'primary',
      message: 'DiskBank 2/2 warm slots pinned',
    },
    {
      id: 'sl-9',
      time: '14:02:11.301',
      tag: 'EBPF_DROP',
      tone: 'primary',
      message: 'VIRTAX_DROPS overlay=0 egress_blocked=1',
    },
  ];
}

export function buildCutoverCliCommand(
  engine: RoutingEngine,
  activeRevision: 'v1' | 'v2',
  target: string | ServiceCliContext,
): string {
  const ctx = resolveCtx(target);
  const nextRev: 'v1' | 'v2' = activeRevision === 'v2' ? 'v1' : 'v2';
  if (engine === 'stock') {
    const nextMachine = nextRev === 'v2' ? 'mch_green_01' : 'mch_blue_01';
    return `vx port route ${portIdFor(ctx.serviceName)} --to ${nextMachine}:${ctx.networkId}:${ctx.appPort}`;
  }
  return `sluice cutover ${ctx.serviceName} --to ${nextRev}`;
}

export function createInitialCutoverState(bundle: WorkbenchBundle): LiveCutoverState {
  return {
    engine: 'sluice',
    activeRevision: 'v1',
    v1Weight: 100,
    v2Weight: 0,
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
    lastActionSummary: 'DirectOverlay steady on v1 (100%); ready for hitless cutover to v2.',
  };
}

export function switchRoutingEngine(
  prev: LiveCutoverState,
  engine: RoutingEngine,
  target: string | ServiceCliContext,
): LiveCutoverState {
  if (prev.engine === engine) return prev;
  const ctx = resolveCtx(target);

  if (engine === 'stock') {
    return {
      ...prev,
      engine: 'stock',
      v1Weight: prev.activeRevision === 'v1' ? 100 : 0,
      v2Weight: prev.activeRevision === 'v2' ? 100 : 0,
      holdGateQueued: 0,
      scenario: 'baseline',
      scenarioLabel: 'Stock vx port route comparison active',
      replicas: buildStockBaselineReplicas(prev.activeRevision),
      receipts: buildStockBaselineReceipts(prev.activeRevision, ctx),
      cliCommand: buildCutoverCliCommand('stock', prev.activeRevision, ctx),
      lastActionSummary: 'Stock vx port route swaps targets without draining active streams.',
    };
  }

  return {
    ...prev,
    engine: 'sluice',
    v1Weight: prev.activeRevision === 'v1' ? 100 : 0,
    v2Weight: prev.activeRevision === 'v2' ? 100 : 0,
    holdGateQueued: 0,
    scenario: 'baseline',
    scenarioLabel: 'Sluice hitless active',
    replicas: buildSluiceSteadyReplicas(prev.activeRevision),
    receipts: buildSluiceSteadyReceipts(prev.activeRevision),
    cliCommand: buildCutoverCliCommand('sluice', prev.activeRevision, ctx),
    lastActionSummary: 'Sluice hitless draining and ArcSwap atomic cutover enabled.',
  };
}

export function triggerCutoverAction(
  prev: LiveCutoverState,
  target: string | ServiceCliContext,
): LiveCutoverState {
  const ctx = resolveCtx(target);
  const nextRev: 'v1' | 'v2' = prev.activeRevision === 'v2' ? 'v1' : 'v2';
  const prevRev = prev.activeRevision;
  const nextMachine = nextRev === 'v2' ? 'mch_green_01' : 'mch_blue_01';
  const prevMachine = prevRev === 'v1' ? 'mch_blue_01' : 'mch_green_01';
  const time1 = nextClock(prev.receipts.length + 1);
  const time2 = nextClock(prev.receipts.length + 2);
  const nextTicks = prev.continuityTicks.slice(1);
  const newTickIndex = (prev.continuityTicks[prev.continuityTicks.length - 1]?.index ?? 49) + 1;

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
          id: nextMachine,
          revision: nextRev,
          phase: 'healthy',
          statusLabel: 'Healthy',
          inFlight: 38,
          capacity: 48,
          metricText: 'in_flight 38',
          detailText: 'stateless DNAT',
          barTone: 'primary',
          barRatio: 0.79,
        },
        {
          id: prevMachine,
          revision: prevRev,
          phase: 'faulted',
          statusLabel: 'TCP RST',
          inFlight: 0,
          capacity: 48,
          metricText: '11 streams reset',
          detailText: 'ungraceful swap',
          barTone: 'crimson',
          barRatio: 0.22,
        },
      ],
      continuityTicks: updatedTicks,
      receipts: [
        ...prev.receipts.slice(-7),
        {
          id: `r-cut-${prev.receipts.length + 1}`,
          time: time1,
          tag: 'VX_ROUTE',
          tone: 'crimson',
          message: `vx port route ${prevRev}->${nextRev} ungraceful swap`,
        },
        {
          id: `r-cut-${prev.receipts.length + 2}`,
          time: time2,
          tag: 'TCP_RST',
          tone: 'crimson',
          message: `${prevMachine} 11 in-flight h2c streams dropped`,
        },
      ],
      cliCommand: `vx port route ${portIdFor(ctx.serviceName)} --to ${nextMachine}:${ctx.networkId}:${ctx.appPort}`,
      lastActionSummary: `Stock vx port route cutover ${prevRev} to ${nextRev} caused 11 TCP resets.`,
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
        id: nextMachine,
        revision: nextRev,
        phase: 'healthy',
        statusLabel: 'Healthy',
        inFlight: 44,
        capacity: 48,
        metricText: 'in_flight 44',
        detailText: 'CoW 43.8% base',
        barTone: 'primary',
        barRatio: 0.92,
      },
      {
        id: prevMachine,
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
        detailText: 'CoW 85.9% shared',
        barTone: 'primary',
        barRatio: 0.68,
        isWarmFork: true,
      },
    ],
    continuityTicks: updatedTicks,
    receipts: [
      ...prev.receipts.slice(-7),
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
        tone: 'amber',
        message: `${prevMachine} GOAWAY 6->0 draining (0 drops)`,
      },
    ],
    cliCommand: `sluice cutover ${ctx.serviceName} --to ${nextRev}`,
    lastActionSummary: `Hitless ArcSwap cutover ${prevRev} to ${nextRev} draining ${prevRev} with 0 dropped streams.`,
  };
}

export function triggerBurst300Action(
  prev: LiveCutoverState,
  target: string | ServiceCliContext,
): LiveCutoverState {
  const ctx = resolveCtx(target);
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
        ...prev.receipts.slice(-7),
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
      cliCommand: `sluice-bench --mode kvm --suites p2 --service ${ctx.serviceName} --out results`,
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
        detailText: 'CoW 43.8% base',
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
        detailText: 'CoW 85.5% shared',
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
        detailText: 'CoW 85.9% shared',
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
        detailText: 'CoW 86.3% shared',
        barTone: 'primary',
        barRatio: 0.71,
        isWarmFork: true,
      },
    ],
    receipts: [
      ...prev.receipts.slice(-7),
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
    cliCommand: `sluice bench --url http://127.0.0.1:${ctx.appPort}/work --requests 300 --concurrency 32 --service ${ctx.serviceName} --burst 4`,
    lastActionSummary: '300 RPS burst absorbed via DiskBank warm forks in 214 ms p50 with 0 drops.',
  };
}

export function triggerCanaryFaultAction(
  prev: LiveCutoverState,
  target: string | ServiceCliContext,
): LiveCutoverState {
  const ctx = resolveCtx(target);
  const t1 = nextClock(prev.receipts.length + 1);
  const t2 = nextClock(prev.receipts.length + 2);

  if (prev.engine === 'stock') {
    return {
      ...prev,
      v1Weight: 75,
      v2Weight: 25,
      holdGateQueued: 0,
      scenario: 'canary_25_fault',
      scenarioLabel: 'Stock port route has no SLO auto-rollback',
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
        ...prev.receipts.slice(-7),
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
          message: 'stock vx port route keeps serving faulted backend',
        },
      ],
      cliCommand: `vx port get ${portIdFor(ctx.serviceName)}`,
      lastActionSummary: 'Stock vx port route continues routing 25% of traffic to faulted canary.',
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
      ...prev.receipts.slice(-7),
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
    cliCommand: `sluice canary ${ctx.serviceName} --revision v2 --weight 25`,
    lastActionSummary: 'Canary 25% fault tripped SLO window in 1.4s and auto-rolled back with 0 resets.',
  };
}

export function triggerHibernateWakeAction(
  prev: LiveCutoverState,
  target: string | ServiceCliContext,
): LiveCutoverState {
  const ctx = resolveCtx(target);
  const t1 = nextClock(prev.receipts.length + 1);
  const t2 = nextClock(prev.receipts.length + 2);

  if (prev.engine === 'stock') {
    return {
      ...prev,
      holdGateQueued: 0,
      scenario: 'hibernate_wake',
      scenarioLabel: 'Stock port route returns 502 while machine is stopped',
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
        ...prev.receipts.slice(-7),
        {
          id: `r-wake-${prev.receipts.length + 1}`,
          time: t1,
          tag: 'HTTP_502',
          tone: 'crimson',
          message: 'no HoldGate while machine stopped',
        },
      ],
      cliCommand: 'vx machine start mch_green_01 --wait',
      lastActionSummary: 'Stock vx port route fails requests with 502 when idle replicas are stopped.',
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
      ...prev.receipts.slice(-7),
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
    cliCommand: `sluice hibernate ${ctx.serviceName}`,
    lastActionSummary: 'HoldGate buffered incoming traffic and woke mch_green_01 in 219 ms with 0 drops.',
  };
}
