import { useState } from 'react';
import type { WorkbenchBundle } from '../types/sluice';
import { CopyButton } from './CopyButton';
import { CheckIcon, StatusMark } from './Icons';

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
    const prev = visible[i - 1];
    const curr = visible[i];
    const xCurr = toX(curr.timeSec).toFixed(1);
    const yPrev = toY(prev.val).toFixed(1);
    const yCurr = toY(curr.val).toFixed(1);
    d += ` H ${xCurr} V ${yCurr}`;
    if (yPrev === yCurr) {
      d += '';
    }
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
  const visibleCount = proofRunning ? Math.min(totalPoints, Math.max(2, proofReplayStep)) : totalPoints;

  const sluicePath = buildStepPath(
    burst.stepSeries.map((p) => ({ timeSec: p.timeSec, val: p.sluiceReplicas })),
    visibleCount,
  );
  const coldPath = buildLinearPath(
    burst.stepSeries.map((p) => ({ timeSec: p.timeSec, val: p.coldOciReplicas })),
    visibleCount,
  );

  const heldRatio =
    cow.logicalCommittedMiB > 0
      ? Math.max(0.04, Math.min(1, cow.physicalHeldMiB / cow.logicalCommittedMiB))
      : 0.21;

  const copyBlockText = reproduceCli.commands.join('\n');

  return (
    <div className="tab-panel-inner">
      <h1 className="visually-hidden">Burst scaling and physical CoW memory proof</h1>

      <div className="proof-grid">
        <section className="proof-cell proof-cell-top-left" aria-labelledby="burst-chart-heading">
          <div className="proof-cell-heading">
            <h2 id="burst-chart-heading">Warm-point burst scaling (5 to 300 RPS)</h2>
            {proofRunning ? (
              <span className="continuity-note" role="status">
                Replaying proof step {visibleCount}/{totalPoints}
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
                const y = 196 - (yVal / 6) * (196 - 18);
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
                const x = 44 + (sec / 5) * (520 - 44);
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

              {/* Inline legends matching Shot B */}
              <g transform="translate(242, 40)">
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
              <g transform="translate(278, 152)">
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
              <span className="kpi-value">{burst.p50WarmForkMs} ms</span>
              <span className="kpi-label">p50 warm fork</span>
            </div>
            <div className="kpi-block">
              <span className="kpi-value">{burst.droppedRequests}</span>
              <span className="kpi-label">Dropped requests</span>
            </div>
            <div className="kpi-block">
              <span className="kpi-value">{burst.speedupFactor}x</span>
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
                  {cow.logicalCommittedMiB.toLocaleString()} MiB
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
                <div className="cow-bar-fill cow-bar-fill-committed" style={{ transform: 'scaleX(1)' }} />
              </div>
            </div>

            <div className="cow-bar-group">
              <div className="cow-bar-meta">
                <span>Physical RAM held ({cow.sharedPct}% CoW shared)</span>
                <strong className="mono tabular">{cow.physicalHeldMiB.toLocaleString()} MiB</strong>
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
                Per-replica copy-on-write memory regions from /dev/virtax-control ABI v{cow.abiVersion}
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
                <li key={item.id} className="verification-item">
                  <button
                    type="button"
                    className="verification-trigger"
                    aria-expanded={isOpen}
                    onClick={() => setExpandedId(isOpen ? null : item.id)}
                  >
                    <span className="verification-left">
                      <StatusMark tone={item.tone} />
                      <span className="verification-text">{item.label}</span>
                    </span>
                    <span className="status-pill" data-tone={item.tone}>
                      {item.badgeText}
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
            <div>
              <div className="console-header">
                <span>{reproduceCli.header}</span>
                <CopyButton
                  text={copyBlockText}
                  label="Copy proof suite commands"
                  variant="console"
                />
              </div>
              <pre className="reproduce-pre">
                <code>
                  {reproduceCli.commands.map((cmd) => `$ ${cmd}`).join('\n')}
                </code>
              </pre>
            </div>

            <div className="reproduce-summary tabular">
              <CheckIcon />
              <span>{reproduceCli.summaryLine}</span>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
