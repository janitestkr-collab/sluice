/**
 * TypeScript contract mirror of crates/sluice-proto/src/types.rs
 * and crates/sluice-sys/src/{abi,ebpf}.rs.
 */

export const PROOF_SCHEMA_VERSION = 'sluice.proof.v1' as const;
export const VIRTAX_DROPS_SLOTS = 32;

export type MatchRule =
  | { type: 'host'; host: string }
  | { type: 'path_prefix'; prefix: string }
  | { type: 'host_and_path'; host: string; prefix: string }
  | { type: 'listen_port'; port: number };

export type UpstreamProtocol = 'http1' | 'h2c_grpc' | 'auto_http';

export interface EgressRule {
  cidr: string;
  protocol: string;
  port_start: number;
  port_end: number;
  allow: boolean;
}

export type EgressPolicy =
  | { mode: 'none' }
  | { mode: 'all' }
  | { mode: 'rules'; rules: EgressRule[] };

export type ProbeKind =
  | { kind: 'http'; path: string }
  | { kind: 'grpc'; service: string }
  | { kind: 'tcp' };

export interface ProbeSpec {
  probe: ProbeKind;
  interval_ms: number;
  timeout_ms: number;
}

export interface DrainPolicy {
  drain_timeout_ms: number;
  h2_goaway_grace_ms: number;
}

export interface ScalePolicy {
  min_replicas: number;
  max_replicas: number;
  target_concurrency: number;
  disk_bank_size: number;
  idle_hibernate_after_s: number;
  max_held_requests: number;
  hold_timeout_ms: number;
  max_concurrent_forks: number;
}

export interface SloPolicy {
  window_s: number;
  min_samples: number;
  max_5xx_ratio: number;
  max_p99_ms: number;
  auto_rollback: boolean;
}

export type TransportMode = 'direct_overlay' | 'inside_tunnel';

export interface ServiceSpec {
  name: string;
  match_rule: MatchRule;
  protocol: UpstreamProtocol;
  app_port: number;
  network_id: string;
  egress_mode: EgressPolicy;
  health_probe: ProbeSpec;
  drain: DrainPolicy;
  scale: ScalePolicy;
  canary_slo: SloPolicy;
  max_retained_points: number;
  transport: TransportMode;
}

export type ReplicaPhase =
  | 'warming'
  | 'healthy'
  | 'draining'
  | 'quiesced'
  | 'hibernated'
  | 'faulted';

export type ReceiptEventKind =
  | 'cutover_started'
  | 'cutover_drained'
  | 'burst_fork_triggered'
  | 'burst_fork_ready'
  | 'hold_gate_coalesced'
  | 'hold_gate_rejected503'
  | 'canary_slo_tripped'
  | 'auto_rollback_complete'
  | 'beacon_verified'
  | 'beacon_spoof_rejected403'
  | 'restore_drill_passed'
  | 'restore_drill_failed'
  | 'pool_budget_blocked'
  | 'cow_telemetry'
  | 'drops_telemetry'
  | 'reconciled_after_restart';

export interface ReceiptEvent {
  seq: number;
  timestamp_ms: number;
  service: string;
  kind: ReceiptEventKind;
  machine_id?: string;
  revision_id?: string;
  detail: Record<string, unknown>;
}

export interface CowRegionEntry {
  region: string;
  own_layer: string;
  memory: string;
  machine_id?: string;
  size_bytes: number;
  held_bytes: number;
  away_bytes: number;
  taken: boolean;
  mapped: boolean;
}

export interface CowSnapshot {
  abi_version: number;
  captured_at_ms: number;
  in_memory_bytes: number;
  put_away_bytes: number;
  room_bytes: number;
  layers: number;
  regions_total: number;
  regions: CowRegionEntry[];
}

export interface DropsSnapshot {
  captured_at_ms: number;
  num_possible_cpus: number;
  map_ids: number[];
  slots: number[];
  by_reason: Record<string, number>;
}

export interface ProofEnvironment {
  virtax_version: string;
  kernel_release: string;
  cpu_count: number;
  memory_bytes: number;
  commit_sha: string;
  gha_run_id?: string;
}

export interface ProofCheck {
  name: string;
  passed: boolean;
  observed: unknown;
  expected: unknown;
  notes?: string;
}

export interface ProofReport {
  schema_version: string;
  suite: string;
  passed: boolean;
  generated_at_rfc3339: string;
  environment: ProofEnvironment;
  summary: Record<string, unknown>;
  checks: ProofCheck[];
  cow_snapshots: CowSnapshot[];
  drops_snapshots: DropsSnapshot[];
  events: ReceiptEvent[];
}

export type ProvenanceKind = 'pre_kvm_fixture' | 'kvm_receipt' | 'live_cluster';

export type RoutingEngine = 'sluice' | 'stock';

export interface ReplicaRow {
  id: string;
  revision: 'v1' | 'v2';
  phase: ReplicaPhase;
  statusLabel: string;
  inFlight: number;
  capacity: number;
  metricText: string;
  detailText: string;
  barTone: 'primary' | 'amber' | 'crimson' | 'muted';
  barRatio: number;
  isWarmFork?: boolean;
}

export interface ConsoleReceiptLine {
  id: string;
  time: string;
  tag: string;
  tone: 'primary' | 'amber' | 'crimson';
  message: string;
}

export interface BurstStepPoint {
  timeSec: number;
  sluiceReplicas: number;
  coldOciReplicas: number;
}

export interface CowTableRow {
  machineId: string;
  committedMiB: number;
  heldMiB: number;
  sharedPct: number;
}

export interface VerificationItem {
  id: string;
  label: string;
  badgeText: string;
  tone: 'primary' | 'amber' | 'crimson';
  observed: string;
  expected: string;
  notes: string;
}

export interface ContinuityTick {
  index: number;
  stockDropped: boolean;
  sluiceDropped: boolean;
}

export interface WorkbenchBundle {
  provenance: ProvenanceKind;
  provenanceNote: string;
  schema_version: string;
  service: string;
  virtaxVersion: string;
  environment: ProofEnvironment;
  cutover: {
    rollingCutovers: number;
    stockTcpResets: number;
    sluiceDroppedStreams: number;
    arcSwapLatencyMs: number;
    initialReplicas: ReplicaRow[];
    continuityTicks: ContinuityTick[];
    initialReceipts: ConsoleReceiptLine[];
    cutoverCli: string;
  };
  burst: {
    p50WarmForkMs: number;
    p50ColdOciMs: number;
    droppedRequests: number;
    speedupFactor: number;
    stepSeries: BurstStepPoint[];
  };
  cow: {
    abiVersion: number;
    replicaCount: number;
    logicalCommittedMiB: number;
    physicalHeldMiB: number;
    sharedPct: number;
    logicalSharedPct?: number;
    privateDirtyMiB?: number;
    singleVmInMemoryDeltaMiB?: number;
    rows: CowTableRow[];
  };
  verification: VerificationItem[];
  reproduceCli: {
    header: string;
    commands: string[];
    summaryLine: string;
  };
  rawProof?: ProofReport;
}

export interface Sha256ManifestEntry {
  file: string;
  sha256: string;
}

export interface EbpfRstProofEvidence {
  schemaVersion: string;
  passed: boolean;
  generatedAt: string;
  loader: string;
  mode: string;
  order: string;
  links: number;
  interfaces: readonly string[];
  cutoverRounds: number;
  stockKernelRstFrames: number;
  stockPublicPort: number;
  stockPublicPortRstTotal: number;
  stockBackend8080RstTotal: number;
  stockClientResets: number;
  stockClientOk: number;
  sluiceKernelRstFrames: number;
  sluiceProxyPort: number;
  sluiceTcpPackets: number;
  sluiceFinPackets: number;
  sluiceClientResets: number;
  sluiceClientOk: number;
  zeroKernelRstOnSluice: boolean;
}

export interface P6NginxProofEvidence {
  schemaVersion: string;
  suite: string;
  passed: boolean;
  generatedAt: string;
  service: string;
  workloadImage: string;
  observedServerHeader: string;
  rollingCutovers: number;
  fastRequestsOk: number;
  v1Responses: number;
  v2Responses: number;
  streamRequestsOk: number;
  sluiceDroppedRequests: number;
  streamIntegrityFailures: number;
  burstReplicasCreated: number;
  diskBankHits: number;
  p50WarmForkMs: number;
  coldOciNginxMs: number;
  forkRpcLatenciesMs: readonly number[];
  goldenPointId: string;
  cowAbiVersion: number;
  cowReplicas: number;
  cowPhysicalHeldMiB: number;
  cowLogicalCommittedMiB: number;
  cowPrivateDirtyMiB: number;
  cowSharedPct: number;
  egressProbeBlocked: boolean;
  egressProbeDropDelta: number;
}

export interface FormalAndBugEvidence {
  modelCheck: {
    schemaVersion: string;
    modelName: string;
    passed: boolean;
    distinctStates: number;
    transitions: number;
    maxBfsDepth: number;
    elapsedMs: number;
    invariantsCount: number;
    contractsCount: number;
    violations: number;
    crashFreeDeadlocks: number;
    crashRecoveryDeadlocks: number;
    structuralMutantsTotal: number;
    structuralMutantsKilled: number;
    deterministicDigestSha256: string;
  };
  sourceMutants: {
    mode: 'dry_run' | 'full';
    total: number;
    valid: number;
    allValid: boolean;
  };
  upstreamBugRepro: {
    schemaVersion: string;
    standaloneZeroSluice: boolean;
    bugReproduced: boolean;
    generatedAt: string;
    upstreamRepo: string;
    upstreamVersion: string;
    upstreamBuildRev: string;
    upstreamLocation: string;
    parentMachineId: string;
    goldenPointId: string;
    forkedMachineId: string;
    staleReportedMachineId: string;
    whoisRejectStatus: number;
    whoisRejectError: string;
    configureCountBefore: number;
    configureCountAfter: number;
    persistedAfterConfigMutation: boolean;
  };
}

export interface LiveKvmEvidenceBundle {
  provenance: 'kvm_receipt';
  runId: string;
  commitSha: string;
  commitShort: string;
  virtaxVersion: string;
  virtaxBuildRev: string;
  kernelRelease: string;
  runnerOs: string;
  cpuCount: number;
  memoryBytes: number;
  generatedAt: string;
  badgeLabel: string;
  p1: {
    rollingCutovers: number;
    sluiceDroppedStreams: number;
    vmsStoppedAndRemoved: number;
    arcSwapP50Ms: number;
    arcSwapP99Ms: number;
    drainP50Ms: number;
    drainP99Ms: number;
    httpOk: number;
    grpcStreamsOk: number;
    grpcFramesEchoed: number;
    wsSessionsOk: number;
    wsFramesEchoed: number;
    stockTcpResets: number;
    stockPortFlips: number;
  };
  p2: {
    p50WarmForkMs: number;
    p95WarmForkMs: number;
    minWarmForkMs: number;
    p50ColdOciMs: number;
    p95ColdOciMs: number;
    speedupFactor: number;
    guestdHooksVerified: number;
    droppedRequests: number;
    abiVersion: number;
    replicas: number;
    logicalMiB: number;
    inMemoryDeltaMiB: number;
    singleVmInMemoryDeltaMiB: number;
    physicalSavingsPct: number;
    privateDirtyMiB: number;
    logicalSharedPct: number;
    privatePageSharedPct: number;
  };
  p3: {
    herdOk: number;
    herdDropped: number;
    wakeRpcCalls: number;
    holdWaitP50Ms: number;
    holdWaitP99Ms: number;
    overflow503RetryAfter1: number;
    overflowAdmitted200: number;
  };
  p4: {
    faultRateInjected: number;
    rollbackTripMs: number;
    canary5xxObserved: number;
    postRollbackV1Ok: number;
    healthyStreamResets: number;
  };
  p5: {
    egressDropDelta: number;
    whoisSpoofStatus: number;
    whoisSpoofError: string;
    whoisValidStatus: number;
    dryBoot2058Abort: boolean;
    burstPromotedViaBeacon: boolean;
    pool1936Captured: number;
    pool1936Retained: number;
    poolUsedMiB: number;
    poolTotalMiB: number;
    sigkillPid: number;
    reattachedReplicas: number;
    orphanDrillPurged: boolean;
  };
  ebpfRst: EbpfRstProofEvidence;
  p6Nginx: P6NginxProofEvidence;
  formalAndBug: FormalAndBugEvidence;
  sha256Manifest: readonly Sha256ManifestEntry[];
}
