import { useMemo, useRef, useState } from 'react';
import type { LiveCutoverState } from '../lib/cutoverEngine';
import { RollingNumber, useSlidingCapsule } from '../lib/motion';
import type { ConsoleReceiptLine, RoutingEngine, TransportMode } from '../types/sluice';
import { CopyButton } from './CopyButton';
import { BurstIcon, CanaryIcon, HibernateIcon, ResetIcon, StatusMark } from './Icons';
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
  'VX_ROUTE',
  'TCP_RST',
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

const KERNEL_TAGS = new Set(['COW_IOCTL', 'EBPF_DROP', 'POOL_CAP', 'RECONCILE']);

function matchesConsoleFilter(entry: ConsoleReceiptLine, filter: ConsoleFilterId): boolean {
  if (filter === 'all') return true;
  if (filter === 'drain') return DRAIN_TAGS.has(entry.tag);
  if (filter === 'whois') return WHOIS_TAGS.has(entry.tag);
  return KERNEL_TAGS.has(entry.tag);
}

interface LiveCutoverTabProps {
  state: LiveCutoverState;
  transport: TransportMode;
  arcSwapLatencyMs: number;
  cowSharedPct: number;
  streamConnected: boolean;
  streamPaused: boolean;
  onToggleStreamPause: () => void;
  onSelectEngine: (engine: RoutingEngine) => void;
  onTriggerBurst: () => void;
  onTriggerCanaryFault: () => void;
  onTriggerHibernateWake: () => void;
  onReset: () => void;
}

export function LiveCutoverTab({
  state,
  transport,
  arcSwapLatencyMs,
  cowSharedPct,
  streamConnected,
  streamPaused,
  onToggleStreamPause,
  onSelectEngine,
  onTriggerBurst,
  onTriggerCanaryFault,
  onTriggerHibernateWake,
  onReset,
}: LiveCutoverTabProps) {
  const [consoleFilter, setConsoleFilter] = useState<ConsoleFilterId>('all');
  const engineTrackRef = useRef<HTMLDivElement | null>(null);
  const filterTrackRef = useRef<HTMLDivElement | null>(null);

  useSlidingCapsule(engineTrackRef, state.engine);
  useSlidingCapsule(filterTrackRef, consoleFilter);

  const transportLabel = transport === 'direct_overlay' ? 'DirectOverlay' : 'InsideTunnel';

  const filteredReceipts = useMemo(
    () => state.receipts.filter((entry) => matchesConsoleFilter(entry, consoleFilter)),
    [state.receipts, consoleFilter],
  );

  return (
    <div className="tab-panel-inner">
      <section className="hero-header" aria-labelledby="cutover-hero-title">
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

          <button
            type="button"
            className="btn-secondary btn-press-md"
            aria-pressed={state.scenario === 'burst_300_rps'}
            onClick={onTriggerBurst}
          >
            <BurstIcon />
            <span>300 RPS Burst</span>
          </button>
          <button
            type="button"
            className="btn-secondary btn-press-md"
            aria-pressed={state.scenario === 'canary_25_fault'}
            onClick={onTriggerCanaryFault}
          >
            <CanaryIcon />
            <span>Canary 25% Fault</span>
          </button>
          <button
            type="button"
            className="btn-secondary btn-press-md"
            aria-pressed={state.scenario === 'hibernate_wake'}
            onClick={onTriggerHibernateWake}
          >
            <HibernateIcon />
            <span>Hibernate &amp; Wake</span>
          </button>
          {state.scenario !== 'baseline' || state.engine !== 'sluice' ? (
            <button type="button" className="btn-secondary btn-press-md" onClick={onReset}>
              <ResetIcon />
              <span>Reset</span>
            </button>
          ) : null}
        </div>
      </section>

      <div className="cutover-grid">
        <section
          className="workbench-frame"
          aria-label="Live replica draining and cutover continuity"
        >
          <div className="pipeline-bar">
            <div className="pipeline-protocols" aria-label="Supported protocols">
              <code className="proto-code">HTTP/1.1</code>
              <code className="proto-code">gRPC h2c</code>
              <code className="proto-code">WS</code>
            </div>
            <div className="pipeline-metrics tabular">
              <span>
                HoldGate: <RollingNumber value={state.holdGateQueued} /> queued
              </span>
              <span>
                ArcSwap: v1 <RollingNumber value={state.v1Weight} />% / v2{' '}
                <RollingNumber value={state.v2Weight} />%
              </span>
            </div>
          </div>

          <TopologyCanvas state={state} transport={transport} />

          <ul className="replica-list" role="list" aria-label="Active Virtax machine replicas">
            {state.replicas.map((replica) => (
              <li key={replica.id} className="replica-row">
                <code className="replica-id">{replica.id}</code>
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
                    style={{
                      transform: `scaleX(${Math.max(0.05, Math.min(1, replica.barRatio))})`,
                    }}
                  />
                </div>
              </li>
            ))}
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
                viewBox="0 0 900 18"
                preserveAspectRatio="none"
                role="img"
                aria-label={`Stock vx route 90-tick continuity strip showing ${state.stockTcpResets} TCP resets`}
              >
                {state.continuityTicks.map((tick, i) => (
                  <rect
                    key={`stock-${tick.index}`}
                    x={i * 10}
                    y={tick.stockDropped ? 0 : 3}
                    width={6}
                    height={tick.stockDropped ? 18 : 12}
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
                viewBox="0 0 900 18"
                preserveAspectRatio="none"
                role="img"
                aria-label={`Sluice Hitless 90-tick continuity strip showing ${state.sluiceDroppedStreams} dropped streams`}
              >
                {state.continuityTicks.map((tick, i) => (
                  <rect
                    key={`sluice-${tick.index}`}
                    x={i * 10}
                    y={1 + (i % 3 === 0 ? 0 : 1)}
                    width={6}
                    height={i % 3 === 0 ? 16 : 14}
                    rx={2}
                    fill={
                      tick.sluiceDropped
                        ? 'var(--color-crimson)'
                        : i % 5 === 0
                          ? 'var(--color-primary)'
                          : 'var(--color-primary-deep)'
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
                  {state.engine === 'stock' ? 'vx route' : transportLabel}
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
                <span className="console-stat-key">ArcSwap</span>
                <span
                  className="console-stat-val mono"
                  data-tone={state.engine === 'stock' ? 'crimson' : 'primary'}
                >
                  {state.engine === 'stock' ? 'TCP RST' : `${arcSwapLatencyMs.toFixed(1)} ms`}
                </span>
              </div>
              <div className="console-stat">
                <span className="console-stat-key">Drops</span>
                <span
                  className="console-stat-val mono"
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
                <span className="console-stat-key">CoW shared</span>
                <span className="console-stat-val mono">
                  <RollingNumber value={cowSharedPct} decimals={1} />%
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
                  onClick={() => setConsoleFilter(f.id)}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>

          <ol
            className="console-log tabular"
            role="log"
            aria-live="polite"
            aria-label="Sluice data-plane receipt events"
          >
            {filteredReceipts.length > 0 ? (
              filteredReceipts.map((entry, idx) => (
                <li
                  key={`${consoleFilter}-${entry.id}`}
                  className="console-entry"
                  data-stagger-i={Math.min(idx, 9)}
                >
                  <span className="console-time">{entry.time}</span>
                  <code className="console-tag" data-tone={entry.tone}>
                    {entry.tag}
                  </code>
                  <span className="console-msg">{entry.message}</span>
                </li>
              ))
            ) : (
              <li className="console-empty">
                No {consoleFilter} events in current window. Trigger a scenario or switch to All.
              </li>
            )}
          </ol>

          <div className="console-cli">
            <code className="console-cli-text">$ {state.cliCommand}</code>
            <CopyButton
              text={state.cliCommand}
              label="Copy Sluice CLI command"
              variant="console"
            />
          </div>
        </aside>
      </div>
    </div>
  );
}
