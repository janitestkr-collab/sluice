import { useEffect, useMemo, useRef, useState } from 'react';
import { LIVE_KVM_EVIDENCE } from '../data/liveEvidence';
import type { LiveCutoverState } from '../lib/cutoverEngine';
import {
  prefersReducedMotion,
  RollingNumber,
  setRatioVar,
  useSlidingCapsule,
} from '../lib/motion';
import { useScrollEdges } from '../lib/useScrollEdges';
import type {
  ConsoleReceiptLine,
  ProvenanceKind,
  RoutingEngine,
  TransportMode,
} from '../types/sluice';
import { CopyButton } from './CopyButton';
import {
  BurstIcon,
  CalmFilterEmptyIcon,
  CanaryIcon,
  HibernateIcon,
  ResetIcon,
  StatusMark,
} from './Icons';
import type { ToastTone } from './Toast';
import { TopologyCanvas } from './TopologyCanvas';

export type ConsoleFilterId = 'all' | 'drain' | 'whois' | 'kernel';

const CONSOLE_FILTERS: { id: ConsoleFilterId; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'drain', label: 'Drain' },
  { id: 'whois', label: 'WhoIs' },
  { id: 'kernel', label: 'Kernel' },
];

const DRAIN_TAGS = new Set([
  'ARC_SWAP',
  'DRAIN',
  'VX_PORT',
  'VX_ROUTE',
  'TCP_RST',
  'NO_DRAIN',
  'SLO_TRIP',
  'ROLLBACK',
  'CANARY_5XX',
  'NO_GATE',
  'HTTP_502',
  'HTTP_503',
]);

const WHOIS_TAGS = new Set([
  'WHOIS_OK',
  'HOLD_GATE',
  'HOLD_503',
  'SPOOF_403',
  'DRILL_OK',
  'DRILL_ERR',
  'FORK_REQ',
  'COLD_OCI',
]);

const KERNEL_TAGS = new Set(['COW_IOCTL', 'EBPF_DROP', 'EBPF_DNAT', 'POOL_CAP', 'RECONCILE']);

const MAX_STAGGER_ITEMS = 6;

function matchesConsoleFilter(entry: ConsoleReceiptLine, filter: ConsoleFilterId): boolean {
  if (filter === 'all') return true;
  if (filter === 'drain') return DRAIN_TAGS.has(entry.tag);
  if (filter === 'whois') return WHOIS_TAGS.has(entry.tag);
  return KERNEL_TAGS.has(entry.tag);
}

function shortMachineId(id: string): string {
  return id.length > 14 && id.startsWith('mch_') ? id.slice(0, 12) : id;
}

interface LiveCutoverTabProps {
  state: LiveCutoverState;
  provenance: ProvenanceKind;
  transport: TransportMode;
  arcSwapLatencyMs: number;
  cowSharedPct: number;
  streamConnected: boolean;
  streamPaused: boolean;
  consoleFilter: ConsoleFilterId;
  flowPaused: boolean;
  dropdownOpen: boolean;
  onChangeConsoleFilter: (next: ConsoleFilterId) => void;
  onToggleFlowPaused: () => void;
  onToggleStreamPause: () => void;
  onSelectEngine: (engine: RoutingEngine) => void;
  onTriggerBurst: () => void;
  onTriggerCanaryFault: () => void;
  onTriggerHibernateWake: () => void;
  onReset: () => void;
  onNotify: (tone: ToastTone, message: string) => void;
}

export function LiveCutoverTab({
  state,
  provenance,
  transport,
  arcSwapLatencyMs,
  cowSharedPct,
  streamConnected,
  streamPaused,
  consoleFilter,
  flowPaused,
  dropdownOpen,
  onChangeConsoleFilter,
  onToggleFlowPaused,
  onToggleStreamPause,
  onSelectEngine,
  onTriggerBurst,
  onTriggerCanaryFault,
  onTriggerHibernateWake,
  onReset,
  onNotify,
}: LiveCutoverTabProps) {
  const engineTrackRef = useRef<HTMLDivElement | null>(null);
  const filterTrackRef = useRef<HTMLDivElement | null>(null);
  const consoleLogRef = useRef<HTMLOListElement | null>(null);

  // Track seen receipt IDs for 1-shot arrival targeting & unread pill count
  const seenIdsRef = useRef<Set<string>>(new Set());
  const prevFilterRef = useRef<ConsoleFilterId>(consoleFilter);
  const hasMountedRef = useRef(false);
  const [unreadCount, setUnreadCount] = useState(0);

  useSlidingCapsule(engineTrackRef, state.engine);
  useSlidingCapsule(filterTrackRef, consoleFilter);

  const transportLabel = transport === 'direct_overlay' ? 'DirectOverlay' : 'InsideTunnel';

  const filteredReceipts = useMemo(
    () => state.receipts.filter((entry) => matchesConsoleFilter(entry, consoleFilter)),
    [state.receipts, consoleFilter],
  );

  const lastReceiptId = filteredReceipts[filteredReceipts.length - 1]?.id ?? '';
  const logEdges = useScrollEdges(consoleLogRef, `${consoleFilter}:${filteredReceipts.length}:${lastReceiptId}`);

  const isInitialOrFilterSwap = !hasMountedRef.current || prevFilterRef.current !== consoleFilter;

  const newEntryIds = useMemo(() => {
    if (isInitialOrFilterSwap) return new Set<string>();
    const newlyArrived = new Set<string>();
    for (const entry of filteredReceipts) {
      if (!seenIdsRef.current.has(entry.id)) {
        newlyArrived.add(entry.id);
      }
    }
    return newlyArrived;
  }, [filteredReceipts, isInitialOrFilterSwap]);

  useEffect(() => {
    const filterSwapped = prevFilterRef.current !== consoleFilter;
    const isInitial = !hasMountedRef.current;

    if (!isInitial && !filterSwapped && newEntryIds.size > 0) {
      if (!logEdges.atBottom) {
        setUnreadCount((count) => count + newEntryIds.size);
      } else {
        const el = consoleLogRef.current;
        if (el && typeof el.scrollTo === 'function') {
          el.scrollTo({
            top: el.scrollHeight,
            behavior: prefersReducedMotion() ? 'auto' : 'smooth',
          });
        }
      }
    }

    if (filterSwapped) {
      setUnreadCount(0);
    }

    for (const entry of state.receipts) {
      seenIdsRef.current.add(entry.id);
    }
    prevFilterRef.current = consoleFilter;
    hasMountedRef.current = true;
  }, [state.receipts, consoleFilter, newEntryIds, logEdges.atBottom]);

  useEffect(() => {
    if (logEdges.atBottom && unreadCount > 0) {
      setUnreadCount(0);
    }
  }, [logEdges.atBottom, unreadCount]);

  function handleJumpToLatest() {
    const el = consoleLogRef.current;
    if (el) {
      if (typeof el.scrollTo === 'function') {
        el.scrollTo({
          top: el.scrollHeight,
          behavior: prefersReducedMotion() ? 'auto' : 'smooth',
        });
      } else {
        el.scrollTop = el.scrollHeight;
      }
    }
    setUnreadCount(0);
  }

  const showJumpLatest = filteredReceipts.length > 0 && (!logEdges.atBottom || unreadCount > 0);

  const tickCount = state.continuityTicks.length;
  const chartWidth = tickCount * 10;

  return (
    <div className="tab-panel-inner">
      <section className="hero-header hero-with-showcase" aria-labelledby="cutover-hero-title">
        <div className="hero-copy-col">
          <h1 id="cutover-hero-title">Zero-drop ingress for Virtax.</h1>
          <p className="hero-lede">
            Graceful HTTP/2, gRPC, and WebSocket draining with sub-300ms warm-point bursts.
          </p>

          <div className="control-strip">
            <div
              ref={engineTrackRef}
              className="segmented-control capsule-track"
              role="group"
              aria-label="Routing engine comparison"
            >
              <button
                type="button"
                className="segment-btn btn-press-md"
                aria-pressed={state.engine === 'stock'}
                onClick={() => onSelectEngine('stock')}
              >
                Stock vx route
              </button>
              <button
                type="button"
                className="segment-btn btn-press-md"
                aria-pressed={state.engine === 'sluice'}
                onClick={() => onSelectEngine('sluice')}
              >
                Sluice Hitless
              </button>
            </div>

            <span className="control-divider" aria-hidden="true" />

            <div className="scenario-grid">
              <button
                type="button"
                className="btn-secondary btn-press-md"
                aria-pressed={state.scenario === 'burst_300_rps'}
                onClick={onTriggerBurst}
              >
                <BurstIcon draw={state.scenario === 'burst_300_rps'} />
                <span>300 RPS Burst</span>
                {state.scenario === 'burst_300_rps' ? (
                  <span className="toggle-dot" aria-hidden="true" />
                ) : null}
              </button>
              <button
                type="button"
                className="btn-secondary btn-press-md"
                aria-pressed={state.scenario === 'canary_25_fault'}
                onClick={onTriggerCanaryFault}
              >
                <CanaryIcon draw={state.scenario === 'canary_25_fault'} />
                <span>Canary 25% Fault</span>
                {state.scenario === 'canary_25_fault' ? (
                  <span className="toggle-dot" aria-hidden="true" />
                ) : null}
              </button>
              <button
                type="button"
                className="btn-secondary btn-press-md"
                aria-pressed={state.scenario === 'hibernate_wake'}
                onClick={onTriggerHibernateWake}
              >
                <HibernateIcon draw={state.scenario === 'hibernate_wake'} />
                <span>Hibernate &amp; Wake</span>
                {state.scenario === 'hibernate_wake' ? (
                  <span className="toggle-dot" aria-hidden="true" />
                ) : null}
              </button>
              {state.scenario !== 'baseline' || state.engine !== 'sluice' ? (
                <button type="button" className="btn-secondary btn-press-md" onClick={onReset}>
                  <ResetIcon />
                  <span>Reset</span>
                </button>
              ) : null}
            </div>
          </div>
        </div>

        <figure className="hero-showcase">
          <img
            src="./assets/sluice-hero-flow.png"
            alt="Sluice dual-channel ingress gate routing live traffic across warm-point replicas"
            className="hero-showcase-img"
            width={1344}
            height={756}
            decoding="async"
          />
        </figure>
      </section>

      <div className="cutover-grid">
        <section
          className="workbench-frame"
          aria-label="Live replica draining and cutover continuity"
        >
          <TopologyCanvas
            state={state}
            provenance={provenance}
            transport={transport}
            streamConnected={streamConnected}
            streamPaused={streamPaused}
            flowPaused={flowPaused}
            dropdownOpen={dropdownOpen}
            onToggleFlowPaused={onToggleFlowPaused}
          />

          <ul className="replica-list" role="list" aria-label="Active Virtax machine replicas">
            {state.replicas.map((replica) => {
              const ratio = Math.max(0.05, Math.min(1, replica.barRatio));
              return (
                <li key={replica.id} className="replica-row" data-tone={replica.barTone}>
                  <code className="replica-id" title={replica.id}>
                    {shortMachineId(replica.id)}
                  </code>
                  <span className="phase-label">
                    <StatusMark tone={replica.barTone} />
                    <span>{replica.statusLabel}</span>
                  </span>
                  <code className="replica-metric tabular">{replica.metricText}</code>
                  <code className="replica-detail tabular">{replica.detailText}</code>
                  <div
                    className="drain-meter"
                    role="progressbar"
                    aria-label={`${replica.id} stream load`}
                    aria-valuemin={0}
                    aria-valuemax={100}
                    aria-valuenow={Math.round(replica.barRatio * 100)}
                  >
                    <div
                      className="drain-meter-fill"
                      data-tone={replica.barTone}
                      ref={setRatioVar(ratio)}
                    />
                  </div>
                </li>
              );
            })}
          </ul>

          <div className="continuity-section">
            <div className="continuity-header">
              <h2>
                <RollingNumber
                  value={state.rollingCutovers}
                  format={(v) => `${Math.round(v)} rolling cutovers`}
                />
              </h2>
              <span className="continuity-note" role="status" aria-live="polite">
                {state.lastActionSummary}
              </span>
            </div>

            <div className="continuity-track">
              <span className="continuity-label tabular">
                <RollingNumber
                  value={state.stockTcpResets}
                  format={(v) => `Stock vx route: ${Math.round(v)} TCP resets`}
                />
              </span>
              <svg
                className="continuity-chart"
                viewBox={`0 0 ${chartWidth} 18`}
                preserveAspectRatio="none"
                role="img"
                aria-label={`Stock vx route ${tickCount}-cutover continuity strip showing ${state.stockTcpResets} TCP resets`}
              >
                {state.continuityTicks.map((tick, i) => (
                  <rect
                    key={`stock-${tick.index}`}
                    x={i * 10}
                    y={2}
                    width={7}
                    height={14}
                    rx={2}
                    fill={
                      tick.stockDropped ? 'var(--color-crimson)' : 'var(--color-hairline-strong)'
                    }
                  />
                ))}
              </svg>
            </div>

            <div className="continuity-track">
              <span className="continuity-label tabular">
                Sluice Hitless: <RollingNumber value={state.sluiceDroppedStreams} /> dropped
                streams
              </span>
              <svg
                className="continuity-chart"
                viewBox={`0 0 ${chartWidth} 18`}
                preserveAspectRatio="none"
                role="img"
                aria-label={`Sluice Hitless ${tickCount}-cutover continuity strip showing ${state.sluiceDroppedStreams} dropped streams`}
              >
                {state.continuityTicks.map((tick, i) => (
                  <rect
                    key={`sluice-${tick.index}`}
                    x={i * 10}
                    y={2}
                    width={7}
                    height={14}
                    rx={2}
                    fill={
                      tick.sluiceDropped ? 'var(--color-crimson)' : 'var(--color-primary-deep)'
                    }
                  />
                ))}
              </svg>
            </div>
          </div>
        </section>

        <aside className="console-panel console-surface" aria-label="Live receipt stream console">
          <div className="console-top">
            <div className="console-header">
              <span className="console-title">Live receipt stream</span>
              <div className="action-row">
                <span
                  className="console-transport mono"
                  data-tone={state.engine === 'stock' ? 'crimson' : 'primary'}
                >
                  {state.engine === 'stock' ? 'vx port route' : transportLabel}
                </span>
                {streamConnected ? (
                  <button
                    type="button"
                    className="btn-console btn-press-sm"
                    onClick={onToggleStreamPause}
                  >
                    {streamPaused ? 'Resume' : 'Pause'}
                  </button>
                ) : null}
              </div>
            </div>

            <div className="console-telemetry tabular" aria-label="Console telemetry summary">
              <div className="console-stat">
                <span className="console-stat-key">Cutover</span>
                <span
                  className="console-stat-val mono tabular"
                  data-tone={state.engine === 'stock' ? 'crimson' : 'primary'}
                >
                  {state.engine === 'stock'
                    ? 'TCP RST'
                    : `${arcSwapLatencyMs < 0.1 ? arcSwapLatencyMs.toFixed(2) : arcSwapLatencyMs.toFixed(1)} ms`}
                </span>
              </div>
              <div className="console-stat">
                <span className="console-stat-key">Drops</span>
                <span
                  className="console-stat-val mono tabular"
                  data-tone={state.engine === 'stock' ? 'crimson' : 'primary'}
                >
                  <RollingNumber
                    value={
                      state.engine === 'stock' ? state.stockTcpResets : state.sluiceDroppedStreams
                    }
                  />
                </span>
              </div>
              <div className="console-stat">
                <span className="console-stat-key">CoW savings</span>
                <span className="console-stat-val mono tabular">
                  {state.engine === 'stock' ? (
                    '0.0%'
                  ) : (
                    <>
                      <RollingNumber value={cowSharedPct} decimals={1} />%
                    </>
                  )}
                </span>
              </div>
            </div>

            <div
              ref={filterTrackRef}
              className="console-filter-bar capsule-track-dark"
              role="group"
              aria-label="Filter receipt events"
            >
              {CONSOLE_FILTERS.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  className="console-filter-chip btn-press-sm"
                  aria-pressed={consoleFilter === f.id}
                  onClick={() => onChangeConsoleFilter(f.id)}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>

          <div className="console-log-wrap">
            <ol
              ref={consoleLogRef}
              className="console-log tabular"
              role="log"
              aria-live="polite"
              aria-label="Sluice data-plane receipt events"
            >
              {filteredReceipts.length > 0 ? (
                filteredReceipts.map((entry, idx) => {
                  const enterMode = isInitialOrFilterSwap
                    ? idx < MAX_STAGGER_ITEMS
                      ? 'stagger'
                      : undefined
                    : newEntryIds.has(entry.id)
                      ? 'new'
                      : undefined;
                  const staggerIndex =
                    enterMode === 'stagger' ? idx : undefined;

                  return (
                    <li
                      key={`${consoleFilter}-${entry.id}`}
                      className="console-entry"
                      data-enter={enterMode}
                      data-stagger-i={staggerIndex}
                    >
                      <span className="console-time tabular">{entry.time}</span>
                      <code className="console-tag" data-tone={entry.tone}>
                        {entry.tag}
                      </code>
                      <span className="console-msg">{entry.message}</span>
                    </li>
                  );
                })
              ) : (
                <li className="console-empty">
                  <div className="console-empty-state">
                    <CalmFilterEmptyIcon />
                    <p className="console-empty-title">No {consoleFilter} events in this window</p>
                    <p className="console-empty-hint">
                      Trigger a routing scenario or return to the full receipt stream.
                    </p>
                    <button
                      type="button"
                      className="btn-console btn-empty-reset btn-press-sm"
                      onClick={() => onChangeConsoleFilter('all')}
                    >
                      Show all
                    </button>
                  </div>
                </li>
              )}
            </ol>

            {showJumpLatest ? (
              <button
                type="button"
                className="jump-latest-pill btn-press-sm"
                onClick={handleJumpToLatest}
              >
                <span>Jump to latest</span>
                {unreadCount > 0 ? (
                  <span className="jump-latest-count tabular">{unreadCount}</span>
                ) : null}
              </button>
            ) : null}
          </div>

          <div className="console-cli">
            <code className="console-cli-text">$ {state.cliCommand}</code>
            <CopyButton
              text={state.cliCommand}
              label="Copy Sluice CLI command"
              copiedMessage="Copied CLI command to clipboard."
              variant="console"
              onNotify={onNotify}
            />
          </div>
        </aside>
      </div>

      <section className="evidence-strip" aria-labelledby="ebpf-proof-heading">
        <div className="evidence-strip-header">
          <div className="evidence-strip-title-group">
            <h2 id="ebpf-proof-heading">Kernel eBPF TCX packet proof</h2>
            <span className="evidence-meta mono">
              Run #{LIVE_KVM_EVIDENCE.runId} {'\u00b7'} {LIVE_KVM_EVIDENCE.ebpfRst.order} across{' '}
              {LIVE_KVM_EVIDENCE.ebpfRst.links} TCX links (
              {LIVE_KVM_EVIDENCE.ebpfRst.interfaces.join(', ')})
            </span>
          </div>
          <span className="status-pill" data-tone="primary">
            Pass {'\u00b7'} {LIVE_KVM_EVIDENCE.ebpfRst.sluiceKernelRstFrames} Sluice RSTs
          </span>
        </div>

        <div className="evidence-metrics tabular">
          <div className="evidence-cell">
            <span className="evidence-label">Stock kernel TCP RSTs</span>
            <span className="evidence-value mono tabular" data-tone="crimson">
              {LIVE_KVM_EVIDENCE.ebpfRst.stockKernelRstFrames}
            </span>
            <span className="evidence-sub">
              {LIVE_KVM_EVIDENCE.ebpfRst.stockPublicPortRstTotal} public port +{' '}
              {LIVE_KVM_EVIDENCE.ebpfRst.stockBackend8080RstTotal} backend across{' '}
              {LIVE_KVM_EVIDENCE.ebpfRst.cutoverRounds} cutovers
            </span>
          </div>

          <div className="evidence-cell">
            <span className="evidence-label">Sluice kernel TCP RSTs</span>
            <span className="evidence-value mono tabular" data-tone="primary">
              {LIVE_KVM_EVIDENCE.ebpfRst.sluiceKernelRstFrames}
            </span>
            <span className="evidence-sub">
              {LIVE_KVM_EVIDENCE.ebpfRst.sluiceTcpPackets.toLocaleString('en-US')} TCP packets,{' '}
              {LIVE_KVM_EVIDENCE.ebpfRst.sluiceFinPackets} clean FINs, 0 resets
            </span>
          </div>

          <div className="evidence-cell">
            <span className="evidence-label">TCX hook coverage</span>
            <span className="evidence-value mono tabular">
              {LIVE_KVM_EVIDENCE.ebpfRst.links} links
            </span>
            <span className="evidence-sub">
              {LIVE_KVM_EVIDENCE.ebpfRst.order} ingress and egress on{' '}
              {LIVE_KVM_EVIDENCE.ebpfRst.interfaces.length} interfaces
            </span>
          </div>

          <div className="evidence-cell">
            <span className="evidence-label">Cutover rounds verified</span>
            <span className="evidence-value mono tabular">
              {LIVE_KVM_EVIDENCE.ebpfRst.cutoverRounds} rounds
            </span>
            <span className="evidence-sub">
              {LIVE_KVM_EVIDENCE.ebpfRst.sluiceClientOk}/{LIVE_KVM_EVIDENCE.ebpfRst.sluiceClientOk}{' '}
              Sluice OK vs {LIVE_KVM_EVIDENCE.ebpfRst.stockClientResets} Stock resets
            </span>
          </div>
        </div>
      </section>
    </div>
  );
}
