import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { BurstCowProofTab } from './components/BurstCowProofTab';
import {
  CutoverIcon,
  PlayProofIcon,
  StatusMark,
  ValidateSpecIcon,
} from './components/Icons';
import { LiveCutoverTab } from './components/LiveCutoverTab';
import { ServiceDropdown } from './components/ServiceDropdown';
import { SluiceLogo } from './components/SluiceLogo';
import {
  ZeroTrustSpecTab,
  type ClusterConnectionState,
} from './components/ZeroTrustSpecTab';
import { SERVICE_PRESETS } from './data/presets';
import {
  createInitialCutoverState,
  switchRoutingEngine,
  triggerBurst300Action,
  triggerCanaryFaultAction,
  triggerCutoverAction,
  triggerHibernateWakeAction,
  type LiveCutoverState,
} from './lib/cutoverEngine';
import { useSlidingCapsule } from './lib/motion';
import {
  getDefaultFixtureBundle,
  receiptEventToConsoleLine,
} from './lib/receiptLoader';
import {
  normalizeClusterUrl,
  openSluicedEventStream,
  probeSluicedCluster,
  pushServiceSpecToCluster,
} from './lib/sluicedClient';
import { validateServiceSpecJson } from './lib/specValidator';
import type { ServiceSpec, WorkbenchBundle } from './types/sluice';

export type WorkbenchTabId = 'cutover' | 'burst' | 'spec';

const TABS: { id: WorkbenchTabId; label: string }[] = [
  { id: 'cutover', label: 'Live Cutover' },
  { id: 'burst', label: 'Burst & CoW Proof' },
  { id: 'spec', label: 'Zero-Trust & Spec' },
];

function readInitialTab(): WorkbenchTabId {
  if (typeof window === 'undefined') return 'cutover';
  const param = new URLSearchParams(window.location.search).get('tab');
  if (param === 'burst' || param === 'spec' || param === 'cutover') {
    return param;
  }
  return 'cutover';
}

export function App() {
  const [activeTab, setActiveTab] = useState<WorkbenchTabId>(readInitialTab);
  const [bundle, setBundle] = useState<WorkbenchBundle>(() => getDefaultFixtureBundle());
  const [activeSpec, setActiveSpec] = useState<ServiceSpec>(() => SERVICE_PRESETS['payments-grpc']);
  const [specText, setSpecText] = useState<string>(() =>
    JSON.stringify(SERVICE_PRESETS['payments-grpc'], null, 2),
  );
  const [cutoverState, setCutoverState] = useState<LiveCutoverState>(() =>
    createInitialCutoverState(getDefaultFixtureBundle()),
  );

  // Proof suite replay animation state for Tab 2
  const [proofRunning, setProofRunning] = useState(false);
  const [proofReplayStep, setProofReplayStep] = useState(10);
  const proofTimerRef = useRef<number | null>(null);

  // Live cluster connector state for Tab 3 + SSE feed into Tab 1
  const [clusterState, setClusterState] = useState<ClusterConnectionState>({
    status: 'disconnected',
    url: 'http://127.0.0.1:9480',
    message: 'Disconnected. Viewing bundled pre_kvm_fixture receipts until connected.',
    eventCount: 0,
  });
  const [streamPaused, setStreamPaused] = useState(false);
  const streamPausedRef = useRef(false);
  streamPausedRef.current = streamPaused;
  const clusterTokenRef = useRef('');
  const closeStreamRef = useRef<(() => void) | null>(null);
  const tabButtonRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const tabListRef = useRef<HTMLDivElement | null>(null);

  useSlidingCapsule(tabListRef, activeTab);

  const specValidation = useMemo(() => validateServiceSpecJson(specText), [specText]);

  const serviceOptions = useMemo(
    () =>
      Object.entries(SERVICE_PRESETS).map(([key, spec]) => ({
        value: key,
        label: key,
        meta: `${spec.protocol} / ${spec.transport === 'direct_overlay' ? 'DirectOverlay' : 'InsideTunnel'}`,
      })),
    [],
  );

  useEffect(() => {
    const labels: Record<WorkbenchTabId, string> = {
      cutover: 'Live Cutover | Sluice',
      burst: 'Burst & CoW Proof | Sluice',
      spec: 'Zero-Trust & Spec | Sluice',
    };
    document.title = labels[activeTab];
  }, [activeTab]);

  useEffect(() => {
    return () => {
      if (proofTimerRef.current !== null) {
        window.clearInterval(proofTimerRef.current);
      }
      closeStreamRef.current?.();
    };
  }, []);

  const selectTab = useCallback((next: WorkbenchTabId) => {
    setActiveTab(next);
    if (typeof window !== 'undefined' && window.history?.replaceState) {
      const url = new URL(window.location.href);
      url.searchParams.set('tab', next);
      window.history.replaceState(null, '', url.toString());
    }
  }, []);

  function handleTabKeyDown(e: React.KeyboardEvent<HTMLButtonElement>, index: number) {
    let nextIndex: number | null = null;
    if (e.key === 'ArrowRight') nextIndex = (index + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') nextIndex = (index - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') nextIndex = 0;
    else if (e.key === 'End') nextIndex = TABS.length - 1;

    if (nextIndex !== null) {
      e.preventDefault();
      selectTab(TABS[nextIndex].id);
      tabButtonRefs.current[nextIndex]?.focus();
    }
  }

  function handleServiceSwitch(serviceKey: string) {
    const preset = SERVICE_PRESETS[serviceKey];
    if (!preset) return;
    setActiveSpec(preset);
    setSpecText(JSON.stringify(preset, null, 2));
    setCutoverState((prev) => ({
      ...prev,
      cliCommand: `sluice cutover ${preset.name} --to rev_${prev.activeRevision}`,
    }));
  }

  function handleRunProofSuite() {
    if (proofTimerRef.current !== null) {
      window.clearInterval(proofTimerRef.current);
    }
    const maxSteps = bundle.burst.stepSeries.length;
    setProofRunning(true);
    setProofReplayStep(2);

    const reducedMotion =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (reducedMotion) {
      setProofReplayStep(maxSteps);
      setProofRunning(false);
      return;
    }

    let step = 2;
    proofTimerRef.current = window.setInterval(() => {
      step += 1;
      setProofReplayStep(step);
      if (step >= maxSteps) {
        if (proofTimerRef.current !== null) {
          window.clearInterval(proofTimerRef.current);
          proofTimerRef.current = null;
        }
        setProofRunning(false);
      }
    }, 180);
  }

  async function handleConnectCluster(rawUrl: string, token: string) {
    closeStreamRef.current?.();
    closeStreamRef.current = null;

    const normalized = normalizeClusterUrl(rawUrl);
    if (!normalized) {
      setClusterState({
        status: 'error',
        url: rawUrl,
        message: 'Enter a valid http:// or https:// sluiced URL.',
        eventCount: 0,
      });
      return;
    }

    clusterTokenRef.current = token;
    setClusterState({
      status: 'connecting',
      url: normalized,
      message: `Probing ${normalized}/v1/health...`,
      eventCount: 0,
    });

    const health = await probeSluicedCluster(normalized, token);
    if (!health.ok) {
      setClusterState({
        status: 'error',
        url: normalized,
        message: health.error ?? 'Unable to reach sluiced endpoint.',
        eventCount: 0,
      });
      return;
    }

    setClusterState({
      status: 'connected',
      url: normalized,
      message: `Connected to ${normalized} (REST + SSE /v1/stream active).`,
      eventCount: 0,
    });

    setBundle((prev) => ({
      ...prev,
      provenance: 'live_cluster',
      virtaxVersion: health.version ? `v${health.version.replace(/^v/, '')}` : prev.virtaxVersion,
    }));

    closeStreamRef.current = openSluicedEventStream(
      normalized,
      (ev) => {
        if (streamPausedRef.current) return;
        const line = receiptEventToConsoleLine(ev);
        setCutoverState((prev) => ({
          ...prev,
          receipts: [...prev.receipts.slice(-11), line],
        }));
        setClusterState((prev) => ({
          ...prev,
          eventCount: prev.eventCount + 1,
        }));
      },
      (errMsg) => {
        setClusterState((prev) => ({
          ...prev,
          status: 'error',
          message: errMsg,
        }));
      },
    );
  }

  function handleDisconnectCluster() {
    closeStreamRef.current?.();
    closeStreamRef.current = null;
    clusterTokenRef.current = '';
    setStreamPaused(false);
    setClusterState((prev) => ({
      status: 'disconnected',
      url: prev.url,
      message: 'Disconnected from sluiced. Showing bundled pre_kvm_fixture receipts.',
      eventCount: 0,
    }));
    setBundle(getDefaultFixtureBundle());
  }

  function handlePrimaryAction() {
    if (activeTab === 'cutover') {
      setCutoverState((prev) => triggerCutoverAction(prev, activeSpec.name));
    } else if (activeTab === 'burst') {
      handleRunProofSuite();
    } else {
      const result = validateServiceSpecJson(specText);
      if (result.valid && result.parsed) {
        setActiveSpec(result.parsed);
      }
    }
  }

  const nextRevision = cutoverState.activeRevision === 'v2' ? 'v1' : 'v2';
  const primaryCtaLabel =
    activeTab === 'cutover'
      ? `Cutover ${cutoverState.activeRevision} \u2192 ${nextRevision}`
      : activeTab === 'burst'
        ? proofRunning
          ? 'Running suite...'
          : 'Run proof suite'
        : 'Validate spec';

  const provenanceLabel =
    bundle.provenance === 'live_cluster'
      ? 'Live sluiced stream'
      : bundle.provenance === 'kvm_receipt'
        ? 'Live KVM receipt'
        : 'Pre-KVM fixture';

  const provenanceTone = bundle.provenance === 'pre_kvm_fixture' ? 'amber' : 'primary';

  return (
    <div className="app-shell">
      <a href="#workbench-main" className="skip-link visually-hidden">
        Skip to workbench
      </a>

      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand-group">
            <a
              href="#workbench-main"
              className="brand-lockup"
              onClick={(e) => {
                e.preventDefault();
                selectTab('cutover');
              }}
            >
              <SluiceLogo size={24} />
              <span className="brand-name">Sluice</span>
            </a>

            <ServiceDropdown
              value={SERVICE_PRESETS[activeSpec.name] ? activeSpec.name : 'payments-grpc'}
              version={bundle.virtaxVersion}
              options={serviceOptions}
              onChange={handleServiceSwitch}
              ariaLabel="Active Virtax service"
            />
          </div>

          <div
            ref={tabListRef}
            className="tablist capsule-track"
            role="tablist"
            aria-label="Sluice operator views"
          >
            {TABS.map((tab, index) => (
              <button
                key={tab.id}
                ref={(el) => {
                  tabButtonRefs.current[index] = el;
                }}
                type="button"
                id={`tab-${tab.id}`}
                role="tab"
                className="tab-button btn-press-md"
                aria-selected={activeTab === tab.id}
                tabIndex={activeTab === tab.id ? 0 : -1}
                onClick={() => selectTab(tab.id)}
                onKeyDown={(e) => handleTabKeyDown(e, index)}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="topbar-actions">
            <span className="provenance-status" role="status" aria-live="polite">
              <StatusMark tone={provenanceTone} />
              <span>{provenanceLabel}</span>
            </span>

            <button
              type="button"
              className="btn-primary btn-press-md"
              onClick={handlePrimaryAction}
              disabled={activeTab === 'burst' && proofRunning}
            >
              {activeTab === 'cutover' ? (
                <CutoverIcon />
              ) : activeTab === 'burst' ? (
                <PlayProofIcon />
              ) : (
                <ValidateSpecIcon />
              )}
              <span>{primaryCtaLabel}</span>
            </button>
          </div>
        </div>
      </header>

      <main id="workbench-main" className="main-workspace" tabIndex={-1}>
        <div
          role="tabpanel"
          className="tab-stage"
          aria-labelledby="tab-cutover"
          hidden={activeTab !== 'cutover'}
        >
          {activeTab === 'cutover' ? (
            <LiveCutoverTab
              state={cutoverState}
              transport={activeSpec.transport}
              arcSwapLatencyMs={bundle.cutover.arcSwapLatencyMs}
              cowSharedPct={bundle.cow.sharedPct}
              streamConnected={clusterState.status === 'connected'}
              streamPaused={streamPaused}
              onToggleStreamPause={() => setStreamPaused((p) => !p)}
              onSelectEngine={(eng) =>
                setCutoverState((prev) => switchRoutingEngine(prev, eng, activeSpec.name))
              }
              onTriggerBurst={() =>
                setCutoverState((prev) => triggerBurst300Action(prev, activeSpec.name))
              }
              onTriggerCanaryFault={() =>
                setCutoverState((prev) => triggerCanaryFaultAction(prev, activeSpec.name))
              }
              onTriggerHibernateWake={() =>
                setCutoverState((prev) => triggerHibernateWakeAction(prev, activeSpec.name))
              }
              onReset={() => setCutoverState(createInitialCutoverState(bundle))}
            />
          ) : null}
        </div>

        <div
          role="tabpanel"
          className="tab-stage"
          aria-labelledby="tab-burst"
          hidden={activeTab !== 'burst'}
        >
          {activeTab === 'burst' ? (
            <BurstCowProofTab
              bundle={bundle}
              proofReplayStep={proofReplayStep}
              proofRunning={proofRunning}
            />
          ) : null}
        </div>

        <div
          role="tabpanel"
          className="tab-stage"
          aria-labelledby="tab-spec"
          hidden={activeTab !== 'spec'}
        >
          {activeTab === 'spec' ? (
            <ZeroTrustSpecTab
              bundle={bundle}
              specText={specText}
              specValidation={specValidation}
              clusterState={clusterState}
              onChangeSpecText={setSpecText}
              onApplySpec={(spec) => {
                setActiveSpec(spec);
                setCutoverState((prev) => ({
                  ...prev,
                  cliCommand: `sluice cutover ${spec.name} --to rev_${prev.activeRevision}`,
                }));
              }}
              onConnectCluster={(url, token) => void handleConnectCluster(url, token)}
              onDisconnectCluster={handleDisconnectCluster}
              onPushSpecToCluster={(spec) =>
                pushServiceSpecToCluster(clusterState.url, spec, clusterTokenRef.current)
              }
              onLoadReceiptBundle={(loaded) => {
                setBundle(loaded);
                setCutoverState(createInitialCutoverState(loaded));
              }}
              onRestoreFixture={() => {
                const fresh = getDefaultFixtureBundle();
                setBundle(fresh);
                setCutoverState(createInitialCutoverState(fresh));
              }}
            />
          ) : null}
        </div>
      </main>

      <footer className="scope-footer">
        <div className="scope-footer-inner">
          <p className="scope-line">
            Scope: Built for stock Virtax {bundle.virtaxVersion} DirectOverlay ingress,
            /dev/virtax-control ABI v{bundle.cow.abiVersion} CoW density, and VIRTAX_DROPS eBPF
            counters.
          </p>
          <p className="scope-line">
            Active provenance is {bundle.provenance} ({bundle.schema_version}); connect a live
            sluiced endpoint or drop in a verbatim GHA KVM proof JSON in Zero-Trust &amp; Spec.
          </p>
        </div>
      </footer>
    </div>
  );
}

export default App;
