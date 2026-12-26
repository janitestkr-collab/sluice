import { useRef } from 'react';
import { LIVE_KVM_EVIDENCE } from '../data/liveEvidence';
import { RollingNumber, setRatioVar } from '../lib/motion';
import { useScrollEdges } from '../lib/useScrollEdges';
import type { WorkbenchBundle } from '../types/sluice';
import { CopyButton } from './CopyButton';
import { CheckIcon, ChevronDownIcon, StatusMark } from './Icons';
import type { ToastTone } from './Toast';

function formatWarmMs(v: number): string {
  return Math.abs(v - Math.round(v)) > 0.005 ? `${v.toFixed(2)} ms` : `${Math.round(v)} ms`;
}

interface BurstCowProofTabProps {
  bundle: WorkbenchBundle;
  proofReplayStep: number;
  proofRunning: boolean;
  expandedId: string | null;
  onToggleExpanded: (id: string) => void;
  onNotify: (tone: ToastTone, message: string) => void;
}

const CHART_X_MIN = 42;
const CHART_X_MAX = 422;
const CHART_Y_MIN = 14;
const CHART_Y_MAX = 164;

function toChartX(sec: number): number {
  return CHART_X_MIN + (sec / 5) * (CHART_X_MAX - CHART_X_MIN);
}

function toChartY(rep: number): number {
  return CHART_Y_MAX - (rep / 6) * (CHART_Y_MAX - CHART_Y_MIN);
}

function buildStepPath(
  points: { timeSec: number; val: number }[],
  maxSteps: number,
): string {
  const visible = points.slice(0, Math.max(2, maxSteps));
  if (visible.length === 0) return '';

  let d = `M ${toChartX(visible[0].timeSec).toFixed(1)} ${toChartY(visible[0].val).toFixed(1)}`;
  for (let i = 1; i < visible.length; i += 1) {
    const curr = visible[i];
    const xCurr = toChartX(curr.timeSec).toFixed(1);
    const yCurr = toChartY(curr.val).toFixed(1);
    d += ` H ${xCurr} V ${yCurr}`;
  }
  return d;
}

export function BurstCowProofTab({
  bundle,
  proofReplayStep,
  proofRunning,
  expandedId,
  onToggleExpanded,
  onNotify,
}: BurstCowProofTabProps) {
  const tableScrollRef = useRef<HTMLDivElement | null>(null);
  const reproducePreRef = useRef<HTMLPreElement | null>(null);
  const { burst, cow, verification, reproduceCli } = bundle;

  useScrollEdges(tableScrollRef, cow.rows.length);
  useScrollEdges(reproducePreRef, reproduceCli.commands.length);

  const totalPoints = burst.stepSeries.length;
  const visibleCount = proofRunning
    ? Math.min(totalPoints, Math.max(2, proofReplayStep))
    : totalPoints;

  const sluicePath = buildStepPath(
    burst.stepSeries.map((p) => ({ timeSec: p.timeSec, val: p.sluiceReplicas })),
    visibleCount,
  );
  const coldPath = buildStepPath(
    burst.stepSeries.map((p) => ({ timeSec: p.timeSec, val: p.coldOciReplicas })),
    visibleCount,
  );

  const visibleStepPoints = burst.stepSeries.slice(0, visibleCount);

  const heldRatio =
    cow.logicalCommittedMiB > 0
      ? Math.max(0.04, Math.min(1, cow.physicalHeldMiB / cow.logicalCommittedMiB))
      : 0.21;

  const unsharedEquivalentMiB =
    typeof cow.singleVmInMemoryDeltaMiB === 'number' && cow.singleVmInMemoryDeltaMiB > 0
      ? cow.replicaCount * cow.singleVmInMemoryDeltaMiB
      : null;

  const copyBlockText = reproduceCli.commands.join('\n');

  return (
    <div className="tab-panel-inner">
      <section className="hero-header hero-with-showcase hero-with-showcase-compact" aria-labelledby="burst-hero-title">
        <div className="hero-copy-col">
          <h1 id="burst-hero-title">Burst scaling and physical CoW proof.</h1>
          <p className="hero-lede">
            Warm-point forks vs. cold OCI boots via /dev/virtax-control ABI v{cow.abiVersion}.
          </p>
        </div>

        <figure className="hero-showcase hero-showcase-compact">
          <img
            src="./assets/cow-memory-layers.png"
            alt="Shared base physical memory slab beneath five copy-on-write replica delta layers"
            className="hero-showcase-img"
            width={1344}
            height={756}
            decoding="async"
          />
        </figure>
      </section>

      <div className="proof-grid">
        <section className="proof-cell proof-cell-top-left" aria-labelledby="burst-chart-heading">
          <div className="proof-cell-heading">
            <h2 id="burst-chart-heading">Warm-point burst scaling (5 to 300 RPS)</h2>
            {proofRunning ? (
              <span className="continuity-note mono tabular" role="status">
                Step {visibleCount}/{totalPoints}
              </span>
            ) : null}
          </div>

          <figure className="burst-figure">
            <ul className="burst-legend tabular" role="list" aria-label="Burst scaling series legend">
              <li className="burst-legend-item">
                <svg className="burst-legend-swatch" width="20" height="8" viewBox="0 0 20 8" aria-hidden="true">
                  <line
                    x1="0"
                    y1="4"
                    x2="20"
                    y2="4"
                    stroke="var(--color-primary-deep)"
                    strokeWidth="2.5"
                    strokeLinecap="round"
                  />
                </svg>
                <span className="burst-legend-primary">
                  Sluice Warm Point + DiskBank ({formatWarmMs(burst.p50WarmForkMs)} p50)
                </span>
              </li>
              <li className="burst-legend-item">
                <svg className="burst-legend-swatch" width="20" height="8" viewBox="0 0 20 8" aria-hidden="true">
                  <line
                    x1="0"
                    y1="4"
                    x2="20"
                    y2="4"
                    stroke="var(--color-ink-mute)"
                    strokeWidth="2"
                    strokeDasharray="5 4"
                    strokeLinecap="round"
                  />
                </svg>
                <span className="burst-legend-muted">
                  Cold OCI baseline ({burst.p50ColdOciMs.toLocaleString('en-US')} ms p50)
                </span>
              </li>
            </ul>

            <span className="burst-axis-label">Ready replicas</span>

            <svg
              className="burst-chart-svg"
              viewBox="0 0 440 196"
              role="img"
              aria-label={`Step chart comparing Sluice Warm Point plus DiskBank at ${burst.p50WarmForkMs}ms p50 against Cold OCI boot baseline at ${burst.p50ColdOciMs}ms p50`}
            >
              {[0, 1, 2, 3, 4, 5, 6].map((yVal) => {
                const y = toChartY(yVal);
                return (
                  <g key={`y-${yVal}`}>
                    <line
                      x1={CHART_X_MIN}
                      y1={y}
                      x2={CHART_X_MAX}
                      y2={y}
                      stroke="var(--color-hairline-cool)"
                      strokeWidth="1"
                    />
                    <text
                      x={CHART_X_MIN - 10}
                      y={y + 4}
                      textAnchor="end"
                      fill="var(--color-ink-mute)"
                      className="burst-chart-tick tabular"
                    >
                      {yVal}
                    </text>
                  </g>
                );
              })}

              {[0, 1, 2, 3, 4, 5].map((sec) => {
                const x = toChartX(sec);
                return (
                  <g key={`x-${sec}`}>
                    <line
                      x1={x}
                      y1={CHART_Y_MAX}
                      x2={x}
                      y2={CHART_Y_MAX + 6}
                      stroke="var(--color-hairline)"
                      strokeWidth="1"
                    />
                    <text
                      x={x}
                      y={188}
                      textAnchor="middle"
                      fill="var(--color-ink-mute)"
                      className="burst-chart-tick tabular"
                    >
                      {sec}s
                    </text>
                  </g>
                );
              })}

              <line
                x1={CHART_X_MIN}
                y1={CHART_Y_MIN}
                x2={CHART_X_MIN}
                y2={CHART_Y_MAX}
                stroke="var(--color-hairline)"
                strokeWidth="1"
              />
              <line
                x1={CHART_X_MIN}
                y1={CHART_Y_MAX}
                x2={CHART_X_MAX}
                y2={CHART_Y_MAX}
                stroke="var(--color-hairline)"
                strokeWidth="1"
              />

              <path
                d={coldPath}
                fill="none"
                stroke="var(--color-ink-mute)"
                strokeWidth="2"
                strokeDasharray="6 5"
                strokeLinejoin="miter"
              />
              <path
                d={sluicePath}
                fill="none"
                stroke="var(--color-primary-deep)"
                strokeWidth="2.5"
                strokeLinejoin="miter"
              />

              {visibleStepPoints.map((pt, idx) =>
                idx === 0 || pt.sluiceReplicas !== visibleStepPoints[idx - 1].sluiceReplicas ? (
                  <circle
                    key={`pt-${pt.timeSec}`}
                    cx={toChartX(pt.timeSec)}
                    cy={toChartY(pt.sluiceReplicas)}
                    r="3.2"
                    fill="var(--surface-card)"
                    stroke="var(--color-primary-deep)"
                    strokeWidth="2"
                  />
                ) : null,
              )}

              {visibleStepPoints.map((pt, idx) =>
                idx === 0 || pt.coldOciReplicas !== visibleStepPoints[idx - 1].coldOciReplicas ? (
                  <circle
                    key={`cold-${pt.timeSec}`}
                    cx={toChartX(pt.timeSec)}
                    cy={toChartY(pt.coldOciReplicas)}
                    r="2.8"
                    fill="var(--surface-card)"
                    stroke="var(--color-ink-mute)"
                    strokeWidth="1.75"
                  />
                ) : null,
              )}
            </svg>

            <span className="burst-axis-label burst-axis-x">Elapsed time</span>
          </figure>

          <div className="kpi-strip tabular">
            <div className="kpi-block">
              <span className="kpi-value tabular">
                <RollingNumber
                  value={burst.p50WarmForkMs}
                  decimals={Math.abs(burst.p50WarmForkMs - Math.round(burst.p50WarmForkMs)) > 0.005 ? 2 : 0}
                  format={formatWarmMs}
                />
              </span>
              <span className="kpi-label">p50 warm fork</span>
            </div>
            <div className="kpi-block">
              <span className="kpi-value tabular">
                <RollingNumber value={burst.droppedRequests} />
              </span>
              <span className="kpi-label">Dropped requests</span>
            </div>
            <div className="kpi-block">
              <span className="kpi-value tabular">
                <RollingNumber
                  value={burst.speedupFactor}
                  decimals={1}
                  format={(v) => `${v.toFixed(1)}x`}
                />
              </span>
              <span className="kpi-label">Faster vs cold OCI</span>
            </div>
          </div>
        </section>

        <section className="proof-cell proof-cell-top-right" aria-labelledby="cow-density-heading">
          <h2 id="cow-density-heading">
            Physical CoW memory density (/dev/virtax-control ABI v{cow.abiVersion})
          </h2>

          <div className="cow-bars">
            <div className="cow-bar-group">
              <div className="cow-bar-meta">
                <span>Logical committed RAM ({cow.replicaCount} replicas)</span>
                <strong className="mono tabular">
                  <RollingNumber
                    value={cow.logicalCommittedMiB}
                    format={(v) => `${Math.round(v).toLocaleString()} MiB`}
                  />
                </strong>
              </div>
              <div
                className="cow-bar-track"
                role="progressbar"
                aria-label="Logical committed RAM"
                aria-valuemin={0}
                aria-valuemax={cow.logicalCommittedMiB}
                aria-valuenow={cow.logicalCommittedMiB}
              >
                <div className="cow-bar-fill cow-bar-fill-committed" ref={setRatioVar(1)} />
              </div>
            </div>

            <div className="cow-bar-group">
              <div className="cow-bar-meta">
                <span>
                  Physical RAM held ({cow.sharedPct.toFixed(1)}% CoW savings
                  {unsharedEquivalentMiB
                    ? ` vs ${unsharedEquivalentMiB.toLocaleString('en-US')} MiB unshared`
                    : ''}
                  )
                </span>
                <strong className="mono tabular">
                  <RollingNumber
                    value={cow.physicalHeldMiB}
                    format={(v) => `${Math.round(v).toLocaleString('en-US')} MiB`}
                  />
                </strong>
              </div>
              <div
                className="cow-bar-track"
                role="progressbar"
                aria-label="Physical RAM held via copy-on-write sharing"
                aria-valuemin={0}
                aria-valuemax={cow.logicalCommittedMiB}
                aria-valuenow={cow.physicalHeldMiB}
              >
                <div className="cow-bar-fill cow-bar-fill-held" ref={setRatioVar(heldRatio)} />
              </div>
            </div>
          </div>

          <div className="table-scroll-frame">
            <div
              ref={tableScrollRef}
              className="table-scroll"
              tabIndex={0}
              role="region"
              aria-labelledby="cow-density-heading"
            >
              <table className="cow-table tabular">
                <caption className="visually-hidden">
                  Per-replica copy-on-write memory regions from /dev/virtax-control ABI v
                  {cow.abiVersion}
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Replica</th>
                    <th scope="col" className="num-col">
                      Committed
                    </th>
                    <th scope="col" className="num-col">
                      Held
                    </th>
                    <th scope="col" className="num-col">
                      Shared %
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {cow.rows.map((row) => (
                    <tr key={row.machineId}>
                      <th scope="row" className="mono">
                        {row.machineId}
                      </th>
                      <td className="num-col mono tabular">{row.committedMiB} MiB</td>
                      <td className="num-col mono tabular">{row.heldMiB} MiB</td>
                      <td className="num-col mono tabular">{row.sharedPct.toFixed(1)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <section className="proof-cell proof-cell-bottom-left" aria-labelledby="zerotrust-heading">
          <h2 id="zerotrust-heading">Zero-trust and SLO verification</h2>
          <ul className="verification-list" role="list">
            {verification.map((item) => {
              const isOpen = expandedId === item.id;
              return (
                <li
                  key={item.id}
                  className="verification-item"
                  data-expanded={isOpen ? 'true' : 'false'}
                >
                  <button
                    type="button"
                    className="verification-trigger btn-press-lg"
                    aria-expanded={isOpen}
                    onClick={() => onToggleExpanded(item.id)}
                  >
                    <span className="verification-left">
                      <StatusMark tone={item.tone} />
                      <span className="verification-text">{item.label}</span>
                    </span>
                    <span className="verification-right">
                      <span className="status-pill" data-tone={item.tone}>
                        {item.badgeText}
                      </span>
                      <ChevronDownIcon />
                    </span>
                  </button>
                  {isOpen ? (
                    <div className="verification-detail">
                      <span>
                        Observed: <code className="mono">{item.observed}</code>
                      </span>
                      <span>
                        Expected: <code className="mono">{item.expected}</code>
                      </span>
                      <span>{item.notes}</span>
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        </section>

        <section className="proof-cell" aria-label="Reproducible CLI command">
          <div className="reproduce-console console-surface">
            <div className="reproduce-top">
              <div className="console-header">
                <span className="console-title">{reproduceCli.header}</span>
                <CopyButton
                  text={copyBlockText}
                  label="Copy proof suite commands"
                  copiedMessage="Copied proof suite commands to clipboard."
                  variant="console"
                  onNotify={onNotify}
                />
              </div>
              <pre
                ref={reproducePreRef}
                className="reproduce-pre"
                tabIndex={0}
                role="region"
                aria-label="Reproducible CLI commands"
              >
                <code>{reproduceCli.commands.map((cmd) => `$ ${cmd}`).join('\n')}</code>
              </pre>
            </div>

            <div className="reproduce-summary tabular">
              <CheckIcon draw />
              <span>{reproduceCli.summaryLine}</span>
            </div>
          </div>
        </section>
      </div>

      <section className="evidence-strip" aria-labelledby="p6-nginx-heading">
        <div className="evidence-strip-header">
          <div className="evidence-strip-title-group">
            <h2 id="p6-nginx-heading">
              Unmodified {LIVE_KVM_EVIDENCE.p6Nginx.observedServerHeader} P6 proof
            </h2>
            <span className="evidence-meta mono">
              Run #{LIVE_KVM_EVIDENCE.runId} {'\u00b7'} Official nginx:alpine digest via
              DirectOverlay (zero custom workload code)
            </span>
          </div>
          <span className="status-pill" data-tone="primary">
            Pass {'\u00b7'} {LIVE_KVM_EVIDENCE.p6Nginx.sluiceDroppedRequests} drops
          </span>
        </div>

        <div className="evidence-metrics tabular">
          <div className="evidence-cell">
            <span className="evidence-label">HTTP requests served</span>
            <span className="evidence-value mono tabular" data-tone="primary">
              {LIVE_KVM_EVIDENCE.p6Nginx.fastRequestsOk.toLocaleString('en-US')}
            </span>
            <span className="evidence-sub">
              {LIVE_KVM_EVIDENCE.p6Nginx.v1Responses.toLocaleString('en-US')} v1 +{' '}
              {LIVE_KVM_EVIDENCE.p6Nginx.v2Responses.toLocaleString('en-US')} v2 across{' '}
              {LIVE_KVM_EVIDENCE.p6Nginx.rollingCutovers} cutovers
            </span>
          </div>

          <div className="evidence-cell">
            <span className="evidence-label">In-flight 96 KiB streams</span>
            <span className="evidence-value mono tabular" data-tone="primary">
              {LIVE_KVM_EVIDENCE.p6Nginx.streamRequestsOk} /{' '}
              {LIVE_KVM_EVIDENCE.p6Nginx.streamRequestsOk}
            </span>
            <span className="evidence-sub">
              {LIVE_KVM_EVIDENCE.p6Nginx.sluiceDroppedRequests} drops,{' '}
              {LIVE_KVM_EVIDENCE.p6Nginx.streamIntegrityFailures} SHA-256 integrity failures
            </span>
          </div>

          <div className="evidence-cell">
            <span className="evidence-label">Physical CoW density</span>
            <span className="evidence-value mono tabular" data-tone="primary">
              {LIVE_KVM_EVIDENCE.p6Nginx.cowPhysicalHeldMiB.toFixed(1)} MiB
            </span>
            <span className="evidence-sub">
              of {LIVE_KVM_EVIDENCE.p6Nginx.cowLogicalCommittedMiB.toLocaleString('en-US')} MiB
              logical ({LIVE_KVM_EVIDENCE.p6Nginx.cowSharedPct.toFixed(1)}% shared,{' '}
              {LIVE_KVM_EVIDENCE.p6Nginx.cowReplicas} VMs)
            </span>
          </div>

          <div className="evidence-cell">
            <span className="evidence-label">Warm-Point burst and egress</span>
            <span className="evidence-value mono tabular">
              {LIVE_KVM_EVIDENCE.p6Nginx.burstReplicasCreated} forks
            </span>
            <span className="evidence-sub">
              {LIVE_KVM_EVIDENCE.p6Nginx.diskBankHits}/{LIVE_KVM_EVIDENCE.p6Nginx.burstReplicasCreated}{' '}
              DiskBank hits, egress probe +{LIVE_KVM_EVIDENCE.p6Nginx.egressProbeDropDelta} blocked
            </span>
          </div>
        </div>
      </section>
    </div>
  );
}
