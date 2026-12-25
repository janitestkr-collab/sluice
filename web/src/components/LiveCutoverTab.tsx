import type { LiveCutoverState } from '../lib/cutoverEngine';
import type { RoutingEngine, TransportMode } from '../types/sluice';
import { CopyButton } from './CopyButton';
import { StatusMark } from './Icons';

interface LiveCutoverTabProps {
  state: LiveCutoverState;
  transport: TransportMode;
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
  streamConnected,
  streamPaused,
  onToggleStreamPause,
  onSelectEngine,
  onTriggerBurst,
  onTriggerCanaryFault,
  onTriggerHibernateWake,
  onReset,
}: LiveCutoverTabProps) {
  const transportLabel = transport === 'direct_overlay' ? 'DirectOverlay' : 'InsideTunnel';

  return (
    <div className="tab-panel-inner">
      <section className="hero-header" aria-labelledby="cutover-hero-title">
        <h1 id="cutover-hero-title">Zero-drop ingress for Virtax.</h1>
        <p className="hero-lede">
          Graceful HTTP/2, gRPC, and WebSocket draining with sub-300ms warm-point bursts.
        </p>

        <div className="control-strip">
          <div className="segmented-control" role="group" aria-label="Routing engine comparison">
            <button
              type="button"
              className="segment-btn"
              aria-pressed={state.engine === 'stock'}
              onClick={() => onSelectEngine('stock')}
            >
              Stock vx route
            </button>
            <button
              type="button"
              className="segment-btn"
              aria-pressed={state.engine === 'sluice'}
              onClick={() => onSelectEngine('sluice')}
            >
              Sluice Hitless
            </button>
          </div>

          <span className="control-divider" aria-hidden="true" />

          <button
            type="button"
            className="btn-secondary"
            aria-pressed={state.scenario === 'burst_300_rps'}
            onClick={onTriggerBurst}
          >
            300 RPS Burst
          </button>
          <button
            type="button"
            className="btn-secondary"
            aria-pressed={state.scenario === 'canary_25_fault'}
            onClick={onTriggerCanaryFault}
          >
            Canary 25% Fault
          </button>
          <button
            type="button"
            className="btn-secondary"
            aria-pressed={state.scenario === 'hibernate_wake'}
            onClick={onTriggerHibernateWake}
          >
            Hibernate &amp; Wake
          </button>
          {state.scenario !== 'baseline' || state.engine !== 'sluice' ? (
            <button type="button" className="btn-secondary" onClick={onReset}>
              Reset
            </button>
          ) : null}
        </div>
      </section>

      <div className="cutover-grid">
        <section className="workbench-frame" aria-label="Live replica draining and cutover continuity">
          <div className="pipeline-bar">
            <div className="pipeline-protocols" aria-label="Supported protocols">
              <code className="proto-code">HTTP/1.1</code>
              <code className="proto-code">gRPC h2c</code>
              <code className="proto-code">WS</code>
            </div>
            <div className="pipeline-metrics tabular">
              <span>HoldGate: {state.holdGateQueued} queued</span>
              <span>
                ArcSwap: v1 {state.v1Weight}% / v2 {state.v2Weight}%
              </span>
            </div>
          </div>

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
                    style={{ transform: `scaleX(${Math.max(0.05, Math.min(1, replica.barRatio))})` }}
                  />
                </div>
              </li>
            ))}
          </ul>

          <div className="continuity-section">
            <div className="continuity-header">
              <h2>{state.rollingCutovers} rolling cutovers</h2>
              <span className="continuity-note" role="status" aria-live="polite">
                {state.lastActionSummary}
              </span>
            </div>

            <div className="continuity-track">
              <span className="continuity-label tabular">
                Stock vx route: {state.stockTcpResets} TCP resets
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
                    y={1}
                    width={6}
                    height={16}
                    rx={2}
                    fill={tick.stockDropped ? 'var(--color-crimson)' : 'var(--color-hairline)'}
                  />
                ))}
              </svg>
            </div>

            <div className="continuity-track">
              <span className="continuity-label tabular">
                Sluice Hitless: {state.sluiceDroppedStreams} dropped streams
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
                    y={1}
                    width={6}
                    height={16}
                    rx={2}
                    fill={tick.sluiceDropped ? 'var(--color-crimson)' : 'var(--color-primary-deep)'}
                  />
                ))}
              </svg>
            </div>
          </div>
        </section>

        <aside className="console-panel console-surface" aria-label="Live receipt stream console">
          <div>
            <div className="console-header">
              <span>Live receipt stream</span>
              <div className="action-row">
                <span>{transportLabel}</span>
                {streamConnected ? (
                  <button
                    type="button"
                    className="btn-console"
                    onClick={onToggleStreamPause}
                  >
                    {streamPaused ? 'Resume' : 'Pause'}
                  </button>
                ) : null}
              </div>
            </div>

            <ol
              className="console-log tabular"
              role="log"
              aria-live="polite"
              aria-label="Sluice data-plane receipt events"
            >
              {state.receipts.map((entry) => (
                <li key={entry.id} className="console-entry">
                  <span className="console-time">{entry.time}</span>
                  <code className="console-tag" data-tone={entry.tone}>
                    {entry.tag}
                  </code>
                  <span className="console-msg">{entry.message}</span>
                </li>
              ))}
            </ol>
          </div>

          <div className="console-cli">
            <code className="console-cli-text">$ {state.cliCommand}</code>
            <CopyButton text={state.cliCommand} label="Copy Sluice CLI command" variant="console" />
          </div>
        </aside>
      </div>
    </div>
  );
}
