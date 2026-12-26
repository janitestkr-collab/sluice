/**
 * Verbatim live-KVM proof evidence bound from ubuntu-26.04 Run #51893274661
 * (stock boxd-sh/virtax v0.1.20 build d9ad17fef3331ffd, commit 47809f5, kernel 7.0.0-1024-azure).
 */
import type { LiveKvmEvidenceBundle } from '../types/sluice';

export const LIVE_KVM_EVIDENCE: LiveKvmEvidenceBundle = {
  "provenance": "kvm_receipt",
  "runId": "51893274661",
  "commitSha": "47809f543736c46292e6b708c4b5a5b563c2bc05",
  "commitShort": "47809f5",
  "virtaxVersion": "v0.1.20",
  "virtaxBuildRev": "d9ad17fef3331ffd",
  "kernelRelease": "7.0.0-1024-azure",
  "runnerOs": "ubuntu-26.04",
  "cpuCount": 4,
  "memoryBytes": 16758349824,
  "generatedAt": "2026-12-26T04:08:35Z",
  "badgeLabel": "Verified KVM · Run #51893274661",
  "p1": {
    "rollingCutovers": 50,
    "sluiceDroppedStreams": 0,
    "vmsStoppedAndRemoved": 50,
    "arcSwapP50Ms": 0.01,
    "arcSwapP99Ms": 0.01,
    "drainP50Ms": 55.46,
    "drainP99Ms": 69.04,
    "httpOk": 3790,
    "grpcStreamsOk": 428,
    "grpcFramesEchoed": 2135,
    "wsSessionsOk": 398,
    "wsFramesEchoed": 1985,
    "stockTcpResets": 2,
    "stockPortFlips": 10
  },
  "p2": {
    "p50WarmForkMs": 178.56,
    "p95WarmForkMs": 860.96,
    "minWarmForkMs": 176.49,
    "p50ColdOciMs": 1255.4,
    "p95ColdOciMs": 1317.56,
    "speedupFactor": 7,
    "guestdHooksVerified": 4,
    "droppedRequests": 0,
    "abiVersion": 2,
    "replicas": 5,
    "logicalMiB": 1280,
    "inMemoryDeltaMiB": 165,
    "singleVmInMemoryDeltaMiB": 151,
    "physicalSavingsPct": 78.1,
    "privateDirtyMiB": 13,
    "logicalSharedPct": 87.1,
    "privatePageSharedPct": 98.9
  },
  "p3": {
    "herdOk": 50,
    "herdDropped": 0,
    "wakeRpcCalls": 1,
    "holdWaitP50Ms": 783.94,
    "holdWaitP99Ms": 787.68,
    "overflow503RetryAfter1": 15,
    "overflowAdmitted200": 10
  },
  "p4": {
    "faultRateInjected": 0.25,
    "rollbackTripMs": 14.82,
    "canary5xxObserved": 3,
    "postRollbackV1Ok": 20,
    "healthyStreamResets": 0
  },
  "p5": {
    "egressDropDelta": 2,
    "whoisSpoofStatus": 403,
    "whoisSpoofError": "spoofed_machine_id",
    "whoisValidStatus": 200,
    "dryBoot2058Abort": true,
    "burstPromotedViaBeacon": true,
    "pool1936Captured": 4,
    "pool1936Retained": 3,
    "poolUsedMiB": 1600,
    "poolTotalMiB": 65536,
    "sigkillPid": 29418,
    "reattachedReplicas": 3,
    "orphanDrillPurged": true
  },
  "ebpfRst": {
    "schemaVersion": "sluice.ebpf-rst.v1",
    "passed": true,
    "generatedAt": "2026-12-26T04:07:36Z",
    "loader": "sluice-ebpf",
    "mode": "tcx",
    "order": "Order::First",
    "links": 8,
    "interfaces": [
      "vx-ing",
      "virtax-net0",
      "virtax-net-tun",
      "lo"
    ],
    "cutoverRounds": 10,
    "stockKernelRstFrames": 40,
    "stockPublicPort": 31871,
    "stockPublicPortRstTotal": 16,
    "stockBackend8080RstTotal": 24,
    "stockClientResets": 8,
    "stockClientOk": 56,
    "sluiceKernelRstFrames": 0,
    "sluiceProxyPort": 18090,
    "sluiceTcpPackets": 4624,
    "sluiceFinPackets": 96,
    "sluiceClientResets": 0,
    "sluiceClientOk": 176,
    "zeroKernelRstOnSluice": true
  },
  "p6Nginx": {
    "schemaVersion": "sluice.proof.v1",
    "suite": "p6-nginx-third-party",
    "passed": true,
    "generatedAt": "2026-12-26T04:08:07Z",
    "service": "nginx-edge",
    "workloadImage": "nginx:alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8",
    "observedServerHeader": "nginx/1.31.11",
    "rollingCutovers": 9,
    "fastRequestsOk": 199414,
    "v1Responses": 95437,
    "v2Responses": 103977,
    "streamRequestsOk": 40,
    "sluiceDroppedRequests": 0,
    "streamIntegrityFailures": 0,
    "burstReplicasCreated": 3,
    "diskBankHits": 3,
    "p50WarmForkMs": 1167,
    "coldOciNginxMs": 1123,
    "forkRpcLatenciesMs": [
      48,
      67,
      70
    ],
    "goldenPointId": "pnt_9046377ae59c6fa39a63",
    "cowAbiVersion": 2,
    "cowReplicas": 4,
    "cowPhysicalHeldMiB": 107.2,
    "cowLogicalCommittedMiB": 1024,
    "cowPrivateDirtyMiB": 9,
    "cowSharedPct": 89.5,
    "egressProbeBlocked": true,
    "egressProbeDropDelta": 2
  },
  "formalAndBug": {
    "modelCheck": {
      "schemaVersion": "sluice.model_check.v2",
      "modelName": "sluice-dekker-arcswap-holdgate-virtax-wal-points",
      "passed": true,
      "distinctStates": 189545,
      "transitions": 1568579,
      "maxBfsDepth": 54,
      "elapsedMs": 112,
      "invariantsCount": 8,
      "contractsCount": 3,
      "violations": 0,
      "crashFreeDeadlocks": 0,
      "crashRecoveryDeadlocks": 0,
      "structuralMutantsTotal": 24,
      "structuralMutantsKilled": 24,
      "deterministicDigestSha256": "ca9f7919d35ba222ba4f7d31e46b45c6cf27c0418735638745ffca93de8b5850"
    },
    "sourceMutants": {
      "mode": "dry_run",
      "total": 18,
      "valid": 18,
      "allValid": true
    },
    "upstreamBugRepro": {
      "schemaVersion": "sluice.upstream-bug-repro.v1",
      "standaloneZeroSluice": true,
      "bugReproduced": true,
      "generatedAt": "2026-12-26T04:08:35Z",
      "upstreamRepo": "boxd-sh/virtax",
      "upstreamVersion": "v0.1.20",
      "upstreamBuildRev": "d9ad17fef3331ffd",
      "upstreamLocation": "guest/init/src/services.rs:177-188 (and Keeper::watch :493)",
      "parentMachineId": "mch_8b47ca30dfba871e754b",
      "goldenPointId": "pnt_5aee9514892c24390c8d",
      "forkedMachineId": "mch_633b5108eb2d35ee123b",
      "staleReportedMachineId": "mch_8b47ca30dfba871e754b",
      "whoisRejectStatus": 403,
      "whoisRejectError": "spoofed_machine_id",
      "configureCountBefore": 1,
      "configureCountAfter": 2,
      "persistedAfterConfigMutation": true
    }
  },
  "sha256Manifest": [
    {
      "file": "ebpf-rst-proof.json",
      "sha256": "1270a19858883a5db8fd078e1877dbd3c1b90edb63f722c31383cdc79810b528"
    },
    {
      "file": "model-check.json",
      "sha256": "1639f79107dbf264efa9672033f62592a62c1920b1980a29bb5c130ab83d56e7"
    },
    {
      "file": "proof-p1.json",
      "sha256": "ee6701145cff2b7801b644904db5deda8b0ea0471b7d8ef6f3b1186c92045ddf"
    },
    {
      "file": "proof-p2.json",
      "sha256": "f67bc5378330ebcaaa69f5f75ff66f95183a49af794fd519dc5d51818f46ae22"
    },
    {
      "file": "proof-p3.json",
      "sha256": "9697e76ec31ce95b53008000983e5dd7574a0b6c39131e560033a13c70fdec84"
    },
    {
      "file": "proof-p4.json",
      "sha256": "8cdc0b5fb092351d0ffaa047e038728fb026413098472715241efd8cad33d49c"
    },
    {
      "file": "proof-p5.json",
      "sha256": "c7ae2953fe78370d74c1484fa562143c4c983a5683df48c10475bc8b3da1c163"
    },
    {
      "file": "proof-p6.json",
      "sha256": "f607c072d735c5921dd6b048f569ac5b98434fa370f2bc3a8f0fe3ec963e5498"
    },
    {
      "file": "receipt-bundle.json",
      "sha256": "49b4e08596c9ad4144bd4377beb2eac92c97f92258d9c8a58a53ad96a59fa54f"
    },
    {
      "file": "source-mutants-dryrun.json",
      "sha256": "03c64387b31f26ec7acc2ffb593f6d81c44df72889ebb227bcd35026844ad660"
    },
    {
      "file": "upstream-bug-repro.json",
      "sha256": "156a0410b7bf13f81d0ecf6fecf5a77f4210bfc8cc9a0e98d094d82c7dc9a93d"
    }
  ]
} as const;
