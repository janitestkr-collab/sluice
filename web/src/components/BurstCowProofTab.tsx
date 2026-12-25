import { useState } from 'react';
import { RollingNumber } from '../lib/motion';
import type { WorkbenchBundle } from '../types/sluice';
import { CopyButton } from './CopyButton';
import { CheckIcon, ChevronDownIcon, StatusMark } from './Icons';

interface BurstCowProofTabProps {
  bundle: WorkbenchBundle;
  proofReplayStep: number;
  proofRunning: boolean;
}

function buildStepPath(
  points: { timeSec: number; val: number }[],
  maxSteps: number,
): string {
  const xMin = 44;
  const xMax = 520;
  const yMin = 18;
  const yMax = 196;
  const toX = (sec: number) => xMin + (sec / 5) * (xMax - xMin);
  const toY = (rep: number) => yMax - (rep / 6) * (yMax - yMin);

  const visible = points.slice(0, Math.max(2, maxSteps));
  if (visible.length === 0) return '';

  let d = `M ${toX(visible[0].timeSec).toFixed(1)} ${toY(visible[0].val).toFixed(1)}`;
  for (let i = 1; i < visible.length; i += 1) {
    const curr = visible[i];
    const xCurr = toX(curr.timeSec).toFixed(1);
    const yCurr = toY(curr.val).toFixed(1);
    d += ` H ${xCurr} V ${yCurr}`;
  }
  return d;
}

function buildLinearPath(
  points: { timeSec: number; val: number }[],
  maxSteps: number,
): string {
  const xMin = 44;
  const xMax = 520;
  const yMin = 18;
  const yMax = 196;
  const toX = (sec: number) => xMin + (sec / 5) * (xMax - xMin);
  const toY = (rep: number) => yMax - (rep / 6) * (yMax - yMin);

  const visible = points.slice(0, Math.max(2, maxSteps));
  return visible
    .map(
      (pt, i) =>
        `${i === 0 ? 'M' : 'L'} ${toX(pt.timeSec).toFixed(1)} ${toY(pt.val).toFixed(1)}`,
    )
    .join(' ');
}

export function BurstCowProofTab({
  bundle,
  proofReplayStep,
  proofRunning,
}: BurstCowProofTabProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const { burst, cow, verification, reproduceCli } = bundle;
  const totalPoints = burst.stepSeries.length;
  const visibleCount = proofRunning
    ? Math.min(totalPoints, Math.max(2, proofReplayStep))
    : totalPoints;

  const sluicePath = buildStepPath(
    burst.stepSeries.map((p) => ({ timeSec: p.timeSec, val: p.sluiceReplicas })),
    visibleCount,
  );
  const coldPath = buildLinearPath(
    burst.stepSeries.map((p) => ({ timeSec: p.timeSec, val: p.coldOciReplicas })),
    visibleCount,
  );

  const visibleStepPoints = burst.stepSeries.slice(0, visibleCount);
  const toX = (sec: number) => 44 + (sec / 5) * (520 - 44);
  const toY = (rep: number) => 196 - (rep / 6) * (196 - 18);

  const heldRatio =
    cow.logicalCommittedMiB > 0
      ? Math.max(0.04, Math.min(1, cow.physicalHeldMiB / cow.logicalCommittedMiB))
      : 0.21;

  const copyBlockText = reproduceCli.commands.join('\n');

  return (
    <div className="tab-panel-inner">
      <section className="hero-header" aria-labelledby="burst-hero-title">
        <h1 id="burst-hero-title">Burst scaling and physical CoW proof.</h1>
        <p className="hero-lede">
          Sub-300ms warm-point replica forks compared against cold OCI boots and measured via
          /dev/virtax-control ABI v{cow.abiVersion}.
        </p>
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
            <svg
              className="burst-chart-svg"
              viewBox="0 0 540 232"
              role="img"
              aria-label={`Step chart comparing Sluice Warm Point plus DiskBank at ${burst.p50WarmForkMs}ms p50 against Cold OCI boot baseline at ${burst.p50ColdOciMs}ms p50`}
            >
              {[0, 1, 2, 3, 4, 5, 6].map((yVal) => {
                const y = toY(yVal);
                return (
                  <g key={`y-${yVal}`}>
                    <line
                      x1={44}
                      y1={y}
                      x2={520}
                      y2={y}
                      stroke="var(--color-hairline-cool)"
                      strokeWidth="1"
                    />
                    <text
                      x={34}
                      y={y + 4}
                      textAnchor="end"
                      fill="var(--color-ink-mute)"
                      fontSize="11"
                    >
                      {yVal}
                    </text>
                  </g>
                );
              })}

              {[0, 1, 2, 3, 4, 5].map((sec) => {
                const x = toX(sec);
                return (
                  <g key={`x-${sec}`}>
                    <line
                      x1={x}
                      y1={196}
                      x2={x}
                      y2={202}
                      stroke="var(--color-hairline)"
                      strokeWidth="1"
                    />
                    <text
                      x={x}
                      y={216}
                      textAnchor="middle"
                      fill="var(--color-ink-mute)"
                      fontSize="11"
                    >
                      {sec}s
                    </text>
                  </g>
                );
              })}

              <line x1={44} y1={18} x2={44} y2={196} stroke="var(--color-hairline)" strokeWidth="1" />
              <line x1={44} y1={196} x2={520} y2={196} stroke="var(--color-hairline)" strokeWidth="1" />

              <path
                d={coldPath}
                fill="none"
                stroke="var(--color-ink-mute)"
                strokeWidth="2"
                strokeDasharray="6 5"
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
                    cx={toX(pt.timeSec)}
                    cy={toY(pt.sluiceReplicas)}
                    r="3.2"
                    fill="var(--surface-card)"
                    stroke="var(--color-primary-deep)"
                    strokeWidth="2"
                  />
                ) : null,
              )}

              <g transform="translate(232, 38)">
                <line
                  x1={0}
                  y1={0}
                  x2={18}
                  y2={0}
                  stroke="var(--color-primary-deep)"
                  strokeWidth="2.5"
                />
                <text x={24} y={4} fill="var(--color-ink)" fontSize="11.5" fontWeight="500">
                  Sluice Warm Point + DiskBank ({burst.p50WarmForkMs} ms p50)
                </text>
              </g>
              <g transform="translate(268, 152)">
                <line
                  x1={0}
                  y1={0}
                  x2={18}
                  y2={0}
                  stroke="var(--color-ink-mute)"
                  strokeWidth="2"
                  strokeDasharray="5 4"
                />
                <text x={24} y={4} fill="var(--color-ink-mute)" fontSize="11.5">
                  Cold OCI baseline ({burst.p50ColdOciMs.toLocaleString()} ms p50)
                </text>
              </g>

              <text x={282} y={230} textAnchor="middle" fill="var(--color-ink-mute)" fontSize="11">
                Elapsed time
              </text>
            </svg>
          </figure>

          <div className="kpi-strip tabular">
            <div className="kpi-block">
              <span className="kpi-value">
                <RollingNumber
                  value={burst.p50WarmForkMs}
                  format={(v) => `${Math.round(v)} ms`}
                />
              </span>
              <span className="kpi-label">p50 warm fork</span>
            </div>
            <div className="kpi-block">
              <span className="kpi-value">
                <RollingNumber value={burst.droppedRequests} />
              </span>
              <span className="kpi-label">Dropped requests</span>
            </div>
            <div className="kpi-block">
              <span className="kpi-value">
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
                <div
                  className="cow-bar-fill cow-bar-fill-committed"
                  style={{ transform: 'scaleX(1)' }}
                />
              </div>
            </div>

            <div className="cow-bar-group">
              <div className="cow-bar-meta">
                <span>Physical RAM held ({cow.sharedPct}% CoW shared)</span>
                <strong className="mono tabular">
                  <RollingNumber
                    value={cow.physicalHeldMiB}
                    format={(v) => `${Math.round(v).toLocaleString()} MiB`}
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
                <div
                  className="cow-bar-fill cow-bar-fill-held"
                  style={{ transform: `scaleX(${heldRatio})` }}
                />
              </div>
            </div>
          </div>

          <div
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
                    <td className="num-col mono">{row.committedMiB} MiB</td>
                    <td className="num-col mono">{row.heldMiB} MiB</td>
                    <td className="num-col mono">{row.sharedPct.toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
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
                    onClick={() => setExpandedId(isOpen ? null : item.id)}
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
                  variant="console"
                />
              </div>
              <pre className="reproduce-pre">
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
    </div>
  );
}
