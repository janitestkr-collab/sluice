import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { BurstCowProofTab } from './components/BurstCowProofTab';
import {
  CutoverIcon,
  PlayProofIcon,
  StatusMark,
  ValidateSpecIcon,
} from './components/Icons';
import { LiveCutoverTab, type ConsoleFilterId } from './components/LiveCutoverTab';
import { ServiceDropdown } from './components/ServiceDropdown';
import { SluiceLogo } from './components/SluiceLogo';
import { ToastViewport, useToastController } from './components/Toast';
import {
  ZeroTrustSpecTab,
  type ClusterConnectionState,
  type SpecActionNote,
} from './components/ZeroTrustSpecTab';
import { SERVICE_PRESETS } from './data/presets';
import {
  buildCutoverCliCommand,
  createInitialCutoverState,
  switchRoutingEngine,
  triggerBurst300Action,
  triggerCanaryFaultAction,
  triggerCutoverAction,
  triggerHibernateWakeAction,
  type LiveCutoverState,
} from './lib/cutoverEngine';
import { prefersReducedMotion, useSlidingCapsule } from './lib/motion';
import {
  formatProvenanceBadge,
  getDefaultReceiptBundle,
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

const TABS: { id: WorkbenchTabId; label: string; shortLabel: string }[] = [
  { id: 'cutover', label: 'Live Cutover', shortLabel: 'Cutover' },
  { id: 'burst', label: 'Burst & CoW Proof', shortLabel: 'Burst & CoW' },
  { id: 'spec', label: 'Zero-Trust & Spec', shortLabel: 'Spec' },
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
  const [bundle, setBundle] = useState<WorkbenchBundle>(() => getDefaultReceiptBundle());
  const [activeSpec, setActiveSpec] = useState<ServiceSpec>(() => SERVICE_PRESETS['payments-grpc']);
  const [specText, setSpecText] = useState<string>(() =>
    JSON.stringify(SERVICE_PRESETS['payments-grpc'], null, 2),
  );
  const [specActionNote, setSpecActionNote] = useState<SpecActionNote | null>(null);
  const [cutoverState, setCutoverState] = useState<LiveCutoverState>(() =>
    createInitialCutoverState(getDefaultReceiptBundle()),
  );

  // Preserved local tab states across tab switches (Gap #11)
  const [consoleFilter, setConsoleFilter] = useState<ConsoleFilterId>('all');
  const [flowPaused, setFlowPaused] = useState(false);
  const [expandedVerificationId, setExpandedVerificationId] = useState<string | null>(null);
  const [clusterUrlInput, setClusterUrlInput] = useState('http://127.0.0.1:9480');
  const [clusterTokenInput, setClusterTokenInput] = useState('');

  // Open dropdown tracking (auto-pauses ambient topology pulse)
  const [dropdownOpen, setDropdownOpen] = useState(false);

  // 1-shot unclipped primary CTA icon draw state
  const [ctaDrawSeq, setCtaDrawSeq] = useState(0);
  const [ctaDrawing, setCtaDrawing] = useState(false);
  const ctaDrawTimerRef = useRef<number | null>(null);

  // Proof suite replay animation state for Tab 2
  const [proofRunning, setProofRunning] = useState(false);
  const [proofReplayStep, setProofReplayStep] = useState(10);
  const proofTimerRef = useRef<number | null>(null);

  // Live cluster connector state for Tab 3 + SSE feed into Tab 1
  const [clusterState, setClusterState] = useState<ClusterConnectionState>({
    status: 'disconnected',
    url: 'http://127.0.0.1:9480',
    message: 'Disconnected. Viewing verified Run #51893274661 KVM receipts until connected.',
    eventCount: 0,
  });
  const [streamPaused, setStreamPaused] = useState(false);
  const streamPausedRef = useRef(false);
  streamPausedRef.current = streamPaused;
  const clusterTokenRef = useRef('');
  const closeStreamRef = useRef<(() => void) | null>(null);
  const tabButtonRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const tabListRef = useRef<HTMLDivElement | null>(null);

  const toastCtrl = useToastController();

  useSlidingCapsule(tabListRef, activeTab);

  const specValidation = useMemo(() => validateServiceSpecJson(specText), [specText]);

  const serviceCtx = useMemo(
    () => ({
      serviceName: activeSpec.name,
      networkId: activeSpec.network_id,
      appPort: activeSpec.app_port,
    }),
    [activeSpec.name, activeSpec.network_id, activeSpec.app_port],
  );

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
      if (ctaDrawTimerRef.current !== null) {
        window.clearTimeout(ctaDrawTimerRef.current);
      }
      closeStreamRef.current?.();
    };
  }, []);

  const triggerCtaDraw = useCallback(() => {
    if (ctaDrawTimerRef.current !== null) {
      window.clearTimeout(ctaDrawTimerRef.current);
      ctaDrawTimerRef.current = null;
    }
    if (prefersReducedMotion()) return;
    setCtaDrawSeq((s) => s + 1);
    setCtaDrawing(true);
    ctaDrawTimerRef.current = window.setTimeout(() => {
      ctaDrawTimerRef.current = null;
      setCtaDrawing(false);
    }, 320);
  }, []);

  const selectTab = useCallback((next: WorkbenchTabId) => {
    if (proofTimerRef.current !== null) {
      window.clearInterval(proofTimerRef.current);
      proofTimerRef.current = null;
      setProofRunning(false);
    }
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
    setSpecActionNote(null);
    setCutoverState((prev) => ({
      ...prev,
      cliCommand: buildCutoverCliCommand(prev.engine, prev.activeRevision, {
        serviceName: preset.name,
        networkId: preset.network_id,
        appPort: preset.app_port,
      }),
    }));
    toastCtrl.showToast('default', `Active service switched to ${preset.name}.`);
  }

  function handleRunProofSuite() {
    if (proofTimerRef.current !== null) {
      window.clearInterval(proofTimerRef.current);
    }
    const maxSteps = bundle.burst.stepSeries.length;
    setProofRunning(true);
    setProofReplayStep(2);

    if (prefersReducedMotion()) {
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
      toastCtrl.showToast('warn', 'Enter a valid http:// or https:// sluiced URL.');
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
      toastCtrl.showToast('warn', health.error ?? 'Unable to reach sluiced endpoint.');
      return;
    }

    setClusterState({
      status: 'connected',
      url: normalized,
      message: `Connected to ${normalized} (REST + SSE /v1/stream active).`,
      eventCount: 0,
    });
    toastCtrl.showToast('success', `Connected to ${normalized}.`);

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
      message: 'Disconnected from sluiced. Showing verified Run #51893274661 KVM receipts.',
      eventCount: 0,
    }));
    setBundle(getDefaultReceiptBundle());
    toastCtrl.showToast('default', 'Disconnected from sluiced cluster.');
  }

  function handlePrimaryAction() {
    triggerCtaDraw();
    if (activeTab === 'cutover') {
      setCutoverState((prev) => triggerCutoverAction(prev, serviceCtx));
    } else if (activeTab === 'burst') {
      handleRunProofSuite();
    } else {
      const result = validateServiceSpecJson(specText);
      if (result.valid && result.parsed) {
        setActiveSpec(result.parsed);
        setCutoverState((prev) => ({
          ...prev,
          cliCommand: buildCutoverCliCommand(prev.engine, prev.activeRevision, {
            serviceName: result.parsed!.name,
            networkId: result.parsed!.network_id,
            appPort: result.parsed!.app_port,
          }),
        }));
        setSpecActionNote({
          tone: 'primary',
          text: `Applied "${result.parsed.name}" (${result.parsed.transport}) to workbench views.`,
        });
        toastCtrl.showToast('success', `Applied ServiceSpec "${result.parsed.name}".`);
      } else {
        setSpecActionNote({
          tone: 'crimson',
          text: 'Resolve ServiceSpec validation errors before applying.',
        });
        toastCtrl.showToast('warn', 'Resolve ServiceSpec validation errors before applying.');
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
        : 'Apply spec';

  const primaryCtaDisabled =
    (activeTab === 'burst' && proofRunning) ||
    (activeTab === 'spec' && (!specValidation.valid || !specValidation.parsed));

  const provenanceLabel = formatProvenanceBadge(bundle);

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
              onOpenChange={setDropdownOpen}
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
                <span className="tab-label-full">{tab.label}</span>
                <span className="tab-label-short" aria-hidden="true">
                  {tab.shortLabel}
                </span>
              </button>
            ))}
          </div>

          <div className="topbar-actions">
            <span
              className="provenance-status"
              data-provenance={bundle.provenance}
              role="status"
              aria-live="polite"
            >
              <StatusMark tone={provenanceTone} />
              <span>{provenanceLabel}</span>
            </span>

            <button
              type="button"
              className="btn-primary btn-press-lg"
              onClick={handlePrimaryAction}
              disabled={primaryCtaDisabled}
            >
              {activeTab === 'cutover' ? (
                <CutoverIcon key={`cut-${ctaDrawSeq}`} draw={ctaDrawing} />
              ) : activeTab === 'burst' ? (
                <PlayProofIcon key={`play-${ctaDrawSeq}`} draw={ctaDrawing} />
              ) : (
                <ValidateSpecIcon key={`val-${ctaDrawSeq}`} draw={ctaDrawing} />
              )}
              <span>{primaryCtaLabel}</span>
            </button>
          </div>
        </div>
      </header>

      <main id="workbench-main" className="main-workspace" tabIndex={-1}>
        <div
          className="mobile-provenance-bar"
          data-provenance={bundle.provenance}
          role="status"
          aria-live="polite"
        >
          <StatusMark tone={provenanceTone} />
          <span>{provenanceLabel}</span>
        </div>

        <div
          role="tabpanel"
          className="tab-stage"
          aria-labelledby="tab-cutover"
          hidden={activeTab !== 'cutover'}
        >
          {activeTab === 'cutover' ? (
            <LiveCutoverTab
              state={cutoverState}
              provenance={bundle.provenance}
              transport={activeSpec.transport}
              arcSwapLatencyMs={bundle.cutover.arcSwapLatencyMs}
              cowSharedPct={bundle.cow.sharedPct}
              streamConnected={clusterState.status === 'connected'}
              streamPaused={streamPaused}
              consoleFilter={consoleFilter}
              flowPaused={flowPaused}
              dropdownOpen={dropdownOpen}
              onChangeConsoleFilter={setConsoleFilter}
              onToggleFlowPaused={() => setFlowPaused((p) => !p)}
              onToggleStreamPause={() => setStreamPaused((p) => !p)}
              onSelectEngine={(eng) =>
                setCutoverState((prev) => switchRoutingEngine(prev, eng, serviceCtx))
              }
              onTriggerBurst={() =>
                setCutoverState((prev) => triggerBurst300Action(prev, serviceCtx))
              }
              onTriggerCanaryFault={() =>
                setCutoverState((prev) => triggerCanaryFaultAction(prev, serviceCtx))
              }
              onTriggerHibernateWake={() =>
                setCutoverState((prev) => triggerHibernateWakeAction(prev, serviceCtx))
              }
              onReset={() => setCutoverState(createInitialCutoverState(bundle))}
              onNotify={toastCtrl.showToast}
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
              expandedId={expandedVerificationId}
              onToggleExpanded={(id) =>
                setExpandedVerificationId((prev) => (prev === id ? null : id))
              }
              onNotify={toastCtrl.showToast}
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
              activeSpec={activeSpec}
              specText={specText}
              specValidation={specValidation}
              specActionNote={specActionNote}
              clusterState={clusterState}
              urlInput={clusterUrlInput}
              tokenInput={clusterTokenInput}
              onChangeUrlInput={setClusterUrlInput}
              onChangeTokenInput={setClusterTokenInput}
              onChangeSpecText={setSpecText}
              onSetSpecActionNote={setSpecActionNote}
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
                const fresh = getDefaultReceiptBundle();
                setBundle(fresh);
                setCutoverState(createInitialCutoverState(fresh));
              }}
              onDropdownOpenChange={setDropdownOpen}
              onNotify={toastCtrl.showToast}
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
            Active source: {provenanceLabel} ({bundle.schema_version}, commit{' '}
            {bundle.environment.commit_sha.slice(0, 7)}). Connect a live sluiced daemon or drop any
            proof JSON in Zero-Trust &amp; Spec.
          </p>
        </div>
      </footer>

      <ToastViewport
        toast={toastCtrl.toast}
        leaving={toastCtrl.leaving}
        onDismiss={toastCtrl.dismiss}
        onPause={toastCtrl.pauseAutoDismiss}
        onResume={toastCtrl.resumeAutoDismiss}
      />
    </div>
  );
}

export default App;
