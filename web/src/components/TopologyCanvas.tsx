import { useState } from 'react';
import type { LiveCutoverState } from '../lib/cutoverEngine';
import { RollingNumber } from '../lib/motion';
import type { TransportMode } from '../types/sluice';
import { StatusMark } from './Icons';

interface TopologyCanvasProps {
  state: LiveCutoverState;
  transport: TransportMode;
}

function replicaLaneY(index: number, total: number): number {
  if (total <= 1) return 72;
  if (total === 2) return index === 0 ? 44 : 100;
  if (total === 3) return 30 + index * 42;
  return 22 + index * 34;
}

function compactReplicaMetric(metricText: string, phase: string): string {
  if (phase === 'faulted') return 'RST';
  if (phase === 'hibernated') return '0 MiB';
  if (metricText.startsWith('0 ')) return '0';
  if (metricText.includes('->')) {
    const match = metricText.match(/(\d+)\s*->\s*(\d+)/);
    return match ? `${match[1]}\u2192${match[2]}` : 'drain';
  }
  const numMatch = metricText.match(/(\d+\s*ms|\d+\/\d+|\d+\.\d+|\d+)/);
  return numMatch ? numMatch[1] : metricText;
}

export function TopologyCanvas({ state, transport }: TopologyCanvasProps) {
  const [flowPaused, setFlowPaused] = useState(false);

  const isStock = state.engine === 'stock';
  const visibleReplicas = state.replicas.slice(0, 4);
  const totalInFlight = visibleReplicas.reduce((sum, r) => sum + r.inFlight, 0);
  const hasFault = visibleReplicas.some((r) => r.barTone === 'crimson' || r.phase === 'faulted');
  const drainingReplica = visibleReplicas.find((r) => r.phase === 'draining');
  const transportName = transport === 'direct_overlay' ? 'DirectOverlay' : 'InsideTunnel';

  const nodeHeight = visibleReplicas.length >= 4 ? 28 : 32;

  const statusTone: 'primary' | 'amber' | 'crimson' = isStock || hasFault
    ? 'crimson'
    : drainingReplica
      ? 'amber'
      : 'primary';

  const statusSummary = isStock
    ? 'Ungraceful swap (TCP RST)'
    : hasFault
      ? 'Replica fault isolated'
      : drainingReplica
        ? `Draining ${drainingReplica.revision} (${state.sluiceDroppedStreams} drops)`
        : `Hitless steady (${state.sluiceDroppedStreams} drops)`;

  const hubSubtitle = isStock
    ? 'Stateless eBPF DNAT'
    : `ArcSwap v1 ${state.v1Weight}% / v2 ${state.v2Weight}%`;

  const hubStatusText =
    state.holdGateQueued > 0
      ? `HoldGate ${state.holdGateQueued} queued`
      : isStock
        ? 'No GOAWAY drain'
        : `${state.sluiceDroppedStreams} dropped streams`;

  const hubStatusTone: 'primary' | 'amber' | 'crimson' =
    state.holdGateQueued > 0 ? 'amber' : isStock ? 'crimson' : 'primary';

  const hubStatusFill =
    hubStatusTone === 'amber'
      ? 'var(--color-amber-tint)'
      : hubStatusTone === 'crimson'
        ? 'var(--color-crimson-tint)'
        : 'var(--color-primary-tint)';

  const hubStatusInk =
    hubStatusTone === 'amber'
      ? 'var(--color-amber-ink)'
      : hubStatusTone === 'crimson'
        ? 'var(--color-crimson-ink)'
        : 'var(--color-primary-ink)';

  return (
    <div
      className="topology-stage"
      data-engine={state.engine}
      data-flow-paused={flowPaused ? 'true' : undefined}
    >
      <div className="topology-bar">
        <div className="topology-bar-left">
          <span className="topology-heading">Packet flow and drain topology</span>
          <span className="topology-mode-chip" data-tone={statusTone}>
            {statusSummary}
          </span>
        </div>

        <div className="topology-bar-right">
          {!isStock ? (
            <span className="topology-inflight mono tabular">
              HoldGate <RollingNumber value={state.holdGateQueued} /> queued
            </span>
          ) : null}
          <button
            type="button"
            className="btn-topology-toggle btn-press-sm"
            onClick={() => setFlowPaused((p) => !p)}
          >
            {flowPaused ? 'Resume flow' : 'Pause flow'}
          </button>
        </div>
      </div>

      {/* Desktop horizontal SVG topology (> 640px) */}
      <svg
        className="topology-diagram"
        viewBox="0 0 692 144"
        role="img"
        aria-label={`Live Virtax packet-flow and replica drain topology diagram in ${isStock ? 'Stock vx route' : 'Sluice Hitless'} mode showing ${visibleReplicas.length} replicas and ${totalInFlight} active streams`}
      >
        {/* Left Ingress Client Node */}
        <g className="topo-node">
          <rect
            x="10"
            y="30"
            width="132"
            height="84"
            rx="8"
            fill="var(--surface-card)"
            stroke="var(--color-hairline)"
            strokeWidth="1"
          />
          <text
            x="24"
            y="54"
            fill="var(--color-ink)"
            fontSize="12"
            fontWeight="500"
          >
            Ingress clients
          </text>
          <text
            x="24"
            y="74"
            fill="var(--color-ink-mute)"
            fontSize="11"
            className="mono"
          >
            h2c / gRPC / WS
          </text>
          <text
            x="24"
            y="96"
            fill={isStock ? 'var(--color-crimson-ink)' : 'var(--color-primary-ink)'}
            fontSize="11"
            fontWeight="500"
            className="mono"
          >
            {totalInFlight} active streams
          </text>
        </g>

        {/* Ingress -> Router Trunk Wire */}
        <line
          x1="142"
          y1="72"
          x2="212"
          y2="72"
          stroke={isStock ? 'var(--color-crimson-border)' : 'var(--color-primary-deep)'}
          strokeOpacity={isStock ? '0.65' : '0.35'}
          strokeWidth="2.5"
          strokeDasharray={isStock ? '5 5' : undefined}
        />
        <line
          x1="142"
          y1="72"
          x2="212"
          y2="72"
          stroke={isStock ? 'var(--color-crimson)' : 'var(--color-primary-deep)'}
          strokeWidth="2.5"
          strokeLinecap="round"
          className={`topo-flow-path ${isStock ? 'is-crimson' : 'is-emerald'}`}
        />

        {/* Center Router Hub */}
        <g className="topo-hub">
          <rect
            x="212"
            y="18"
            width="180"
            height="108"
            rx="10"
            fill="var(--surface-card)"
            stroke={isStock ? 'var(--color-crimson-border)' : 'var(--color-primary-border)'}
            strokeWidth="1.5"
          />
          <text
            x="228"
            y="42"
            fill={isStock ? 'var(--color-crimson-ink)' : 'var(--color-ink)'}
            fontSize="12.5"
            fontWeight="500"
          >
            {isStock ? 'Stock vx route' : `Sluice ${transportName}`}
          </text>
          <text
            x="228"
            y="62"
            fill="var(--color-ink-mute)"
            fontSize="11"
            className="mono"
          >
            {hubSubtitle}
          </text>

          {/* Status Pill Inside Router Hub */}
          <rect
            x="228"
            y="78"
            width="148"
            height="28"
            rx="6"
            fill={hubStatusFill}
          />
          <text
            x="302"
            y="96"
            textAnchor="middle"
            fill={hubStatusInk}
            fontSize="11"
            fontWeight="500"
            className="mono"
          >
            {hubStatusText}
          </text>
        </g>

        {/* Router -> Replica Lanes & Target Nodes */}
        {visibleReplicas.map((replica, idx) => {
          const cy = replicaLaneY(idx, visibleReplicas.length);
          const topY = cy - nodeHeight / 2;
          const isFaulted = replica.barTone === 'crimson' || replica.phase === 'faulted';
          const isDraining = replica.barTone === 'amber' || replica.phase === 'draining';
          const isMuted =
            replica.barTone === 'muted' ||
            replica.phase === 'hibernated' ||
            replica.phase === 'warming';

          const pathD = `M 392 72 C 424 72, 446 ${cy}, 490 ${cy}`;

          const laneStroke = isFaulted
            ? 'var(--color-crimson)'
            : isDraining
              ? 'var(--color-amber)'
              : isMuted
                ? 'var(--color-hairline-strong)'
                : 'var(--color-primary-deep)';

          const nodeBorder = isFaulted
            ? 'var(--color-crimson-border)'
            : isDraining
              ? 'var(--color-amber-border)'
              : isMuted
                ? 'var(--color-hairline)'
                : 'var(--color-primary-border)';

          const nodeDot = isFaulted
            ? 'var(--color-crimson)'
            : isDraining
              ? 'var(--color-amber)'
              : isMuted
                ? 'var(--color-ink-mute-2)'
                : 'var(--color-primary-deep)';

          const metricLabel = compactReplicaMetric(replica.metricText, replica.phase);
          const midX = 442;
          const midY = cy;

          return (
            <g key={replica.id}>
              {/* Active Semantic Packet Lane */}
              {isFaulted ? (
                <>
                  <path
                    d={pathD}
                    fill="none"
                    stroke="var(--color-crimson)"
                    strokeWidth="2"
                    strokeDasharray="4 5"
                  />
                  {/* Crimson RST Severance Marker */}
                  <rect
                    x={midX - 20}
                    y={midY - 9}
                    width="40"
                    height="18"
                    rx="4"
                    fill="var(--color-crimson-tint)"
                    stroke="var(--color-crimson-border)"
                    strokeWidth="1"
                  />
                  <text
                    x={midX}
                    y={midY + 3.5}
                    textAnchor="middle"
                    fill="var(--color-crimson-ink)"
                    fontSize="10.5"
                    fontWeight="500"
                    className="mono"
                  >
                    RST
                  </text>
                </>
              ) : isDraining ? (
                <>
                  <path
                    d={pathD}
                    fill="none"
                    stroke="var(--color-amber)"
                    strokeOpacity="0.32"
                    strokeWidth="2.25"
                  />
                  <path
                    d={pathD}
                    fill="none"
                    stroke="var(--color-amber)"
                    strokeWidth="2.25"
                    strokeLinecap="round"
                    className="topo-flow-path is-amber"
                  />
                  <rect
                    x={midX - 24}
                    y={midY - 9}
                    width="48"
                    height="18"
                    rx="4"
                    fill="var(--color-amber-tint)"
                    stroke="var(--color-amber-border)"
                    strokeWidth="1"
                  />
                  <text
                    x={midX}
                    y={midY + 3.5}
                    textAnchor="middle"
                    fill="var(--color-amber-ink)"
                    fontSize="10.5"
                    fontWeight="500"
                    className="mono"
                  >
                    {metricLabel}
                  </text>
                </>
              ) : isMuted ? (
                <path
                  d={pathD}
                  fill="none"
                  stroke={laneStroke}
                  strokeWidth="1.5"
                  strokeDasharray="3 4"
                />
              ) : (
                <>
                  <path
                    d={pathD}
                    fill="none"
                    stroke="var(--color-primary-deep)"
                    strokeOpacity="0.34"
                    strokeWidth="2.5"
                  />
                  <path
                    d={pathD}
                    fill="none"
                    stroke="var(--color-primary-deep)"
                    strokeWidth="2.5"
                    strokeLinecap="round"
                    className="topo-flow-path is-emerald"
                  />
                </>
              )}

              {/* Target Replica Box */}
              <rect
                x="490"
                y={topY}
                width="192"
                height={nodeHeight}
                rx="6"
                fill="var(--surface-card)"
                stroke={nodeBorder}
                strokeWidth="1"
              />
              <circle cx="503" cy={cy} r="3.5" fill={nodeDot} />
              <text
                x="512"
                y={cy + 3.5}
                fill="var(--color-ink)"
                fontSize="10.5"
                fontWeight="500"
                className="mono"
              >
                {replica.revision} {replica.id}
              </text>
              <text
                x="672"
                y={cy + 3.5}
                textAnchor="end"
                fill={
                  isFaulted
                    ? 'var(--color-crimson-ink)'
                    : isDraining
                      ? 'var(--color-amber-ink)'
                      : 'var(--color-ink-mute)'
                }
                fontSize="10.5"
                className="mono"
              >
                {metricLabel}
              </text>
            </g>
          );
        })}
      </svg>

      {/* Mobile stacked topology (<= 640px, >= 12px readable text) */}
      <div className="topology-mobile" aria-hidden="true">
        <div className="topo-mobile-card">
          <div className="topo-mobile-row">
            <span className="topo-mobile-title">Ingress clients</span>
            <span
              className="topo-mobile-metric mono tabular"
              data-tone={isStock ? 'crimson' : 'primary'}
            >
              {totalInFlight} active streams
            </span>
          </div>
          <span className="topo-mobile-sub mono">h2c / gRPC / WS</span>
        </div>

        <div className="topo-mobile-arrow" data-tone={isStock ? 'crimson' : 'primary'} />

        <div className="topo-mobile-card topo-mobile-hub" data-tone={isStock ? 'crimson' : 'primary'}>
          <div className="topo-mobile-row">
            <span className="topo-mobile-title">
              {isStock ? 'Stock vx route' : `Sluice ${transportName}`}
            </span>
            <span className="topo-mobile-pill mono" data-tone={hubStatusTone}>
              {hubStatusText}
            </span>
          </div>
          <span className="topo-mobile-sub mono">{hubSubtitle}</span>
        </div>

        <div className="topo-mobile-arrow" data-tone={isStock ? 'crimson' : 'primary'} />

        <div className="topo-mobile-replicas">
          {visibleReplicas.map((replica) => {
            const metricLabel = compactReplicaMetric(replica.metricText, replica.phase);
            return (
              <div
                key={`mob-${replica.id}`}
                className="topo-mobile-replica"
                data-tone={replica.barTone}
              >
                <span className="topo-mobile-replica-id mono">
                  <StatusMark tone={replica.barTone} />
                  <span>
                    {replica.revision} {replica.id}
                  </span>
                </span>
                <span className="topo-mobile-replica-val mono tabular" data-tone={replica.barTone}>
                  {metricLabel}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
