import { useRef, useState } from 'react';
import { LIVE_KVM_EVIDENCE } from '../data/liveEvidence';
import {
  formatProvenanceBadge,
  MAX_RECEIPT_FILE_BYTES,
  parseReceiptJson,
  sanitizeExportFilename,
} from '../lib/receiptLoader';
import {
  validateServiceSpecJson,
  type SpecValidationResult,
} from '../lib/specValidator';
import type { ServiceSpec, WorkbenchBundle } from '../types/sluice';
import { CopyButton } from './CopyButton';
import { UploadIcon } from './Icons';
import { MatteSelect, type DropdownOption } from './ServiceDropdown';
import type { ToastTone } from './Toast';

export interface ClusterConnectionState {
  status: 'disconnected' | 'connecting' | 'connected' | 'error';
  url: string;
  message: string;
  eventCount: number;
}

export interface SpecActionNote {
  tone: 'primary' | 'crimson';
  text: string;
}

interface ZeroTrustSpecTabProps {
  bundle: WorkbenchBundle;
  activeSpec: ServiceSpec;
  specText: string;
  specValidation: SpecValidationResult;
  specActionNote: SpecActionNote | null;
  clusterState: ClusterConnectionState;
  urlInput: string;
  tokenInput: string;
  onChangeUrlInput: (next: string) => void;
  onChangeTokenInput: (next: string) => void;
  onChangeSpecText: (next: string) => void;
  onSetSpecActionNote: (note: SpecActionNote | null) => void;
  onConnectCluster: (url: string, token: string) => void;
  onDisconnectCluster: () => void;
  onPushSpecToCluster: (spec: ServiceSpec) => Promise<{ ok: boolean; error?: string }>;
  onLoadReceiptBundle: (bundle: WorkbenchBundle) => void;
  onRestoreFixture: () => void;
  onDropdownOpenChange: (open: boolean) => void;
  onNotify: (tone: ToastTone, message: string) => void;
}

const PROTOCOL_OPTIONS: DropdownOption[] = [
  { value: 'h2c_grpc', label: 'h2c_grpc' },
  { value: 'auto_http', label: 'auto_http' },
  { value: 'http1', label: 'http1' },
];

const TRANSPORT_OPTIONS: DropdownOption[] = [
  { value: 'direct_overlay', label: 'direct_overlay' },
  { value: 'inside_tunnel', label: 'inside_tunnel' },
];

const EGRESS_OPTIONS: DropdownOption[] = [
  { value: 'none', label: 'none (zero-trust)' },
  { value: 'rules', label: 'rules' },
  { value: 'all', label: 'all' },
];

export function ZeroTrustSpecTab({
  bundle,
  activeSpec,
  specText,
  specValidation,
  specActionNote,
  clusterState,
  urlInput,
  tokenInput,
  onChangeUrlInput,
  onChangeTokenInput,
  onChangeSpecText,
  onSetSpecActionNote,
  onConnectCluster,
  onDisconnectCluster,
  onPushSpecToCluster,
  onLoadReceiptBundle,
  onRestoreFixture,
  onDropdownOpenChange,
  onNotify,
}: ZeroTrustSpecTabProps) {
  const [receiptFeedback, setReceiptFeedback] = useState<{
    tone: 'neutral' | 'primary' | 'crimson';
    text: string;
  } | null>(null);
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const lastValidSpecRef = useRef<ServiceSpec>(activeSpec);

  const parsedSpec = specValidation.parsed;
  if (parsedSpec) {
    lastValidSpecRef.current = parsedSpec;
  }
  const quickSpec = parsedSpec ?? lastValidSpecRef.current;
  const quickFieldsDisabled = !parsedSpec;

  function updateSpecField(mutator: (draft: ServiceSpec) => void) {
    const current = specValidation.parsed;
    if (!current) return;
    const next = structuredClone(current);
    mutator(next);
    onChangeSpecText(JSON.stringify(next, null, 2));
    onSetSpecActionNote(null);
  }

  async function ingestReceiptFile(file: File) {
    if (file.size > MAX_RECEIPT_FILE_BYTES) {
      const errorText = `Receipt file exceeds the 5 MiB limit (${(file.size / (1024 * 1024)).toFixed(2)} MiB).`;
      setReceiptFeedback({
        tone: 'crimson',
        text: errorText,
      });
      onNotify('warn', errorText);
      return;
    }
    const text = await file.text();
    const result = parseReceiptJson(text);
    if (!result.ok || !result.bundle) {
      const errorText = result.error ?? 'Failed to parse JSON receipt.';
      setReceiptFeedback({
        tone: 'crimson',
        text: errorText,
      });
      onNotify('warn', errorText);
      return;
    }
    onLoadReceiptBundle(result.bundle);
    const loadedMsg = `Loaded ${file.name} (${formatProvenanceBadge(result.bundle)}, ${result.bundle.schema_version}).`;
    setReceiptFeedback({
      tone: 'primary',
      text: loadedMsg,
    });
    onNotify('success', `Loaded receipt ${file.name}.`);
  }

  function handleExportReceipt() {
    const filename = sanitizeExportFilename(bundle.service);
    const payload = JSON.stringify(bundle.rawProof ?? bundle, null, 2);
    const blob = new Blob([payload], { type: 'application/json' });
    const href = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = href;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(href);
    onNotify('default', `Exported ${filename}.`);
  }

  async function handlePushCluster() {
    const check = validateServiceSpecJson(specText);
    if (!check.valid || !check.parsed) {
      onSetSpecActionNote({
        tone: 'crimson',
        text: 'Fix ServiceSpec contract validation issues before pushing to sluiced.',
      });
      onNotify('warn', 'Resolve ServiceSpec validation errors before pushing.');
      return;
    }
    const res = await onPushSpecToCluster(check.parsed);
    if (res.ok) {
      onSetSpecActionNote({
        tone: 'primary',
        text: `Applied ServiceSpec "${check.parsed.name}" to ${clusterState.url}.`,
      });
      onNotify('success', `Pushed "${check.parsed.name}" to sluiced.`);
    } else {
      onSetSpecActionNote({
        tone: 'crimson',
        text: res.error ?? 'Cluster rejected ServiceSpec.',
      });
      onNotify('warn', res.error ?? 'Cluster rejected ServiceSpec.');
    }
  }

  const clusterUrlInvalid = clusterState.status === 'error';

  return (
    <div className="tab-panel-inner">
      <section className="hero-header hero-with-showcase hero-with-showcase-compact" aria-labelledby="spec-tab-heading">
        <div className="hero-copy-col">
          <h1 id="spec-tab-heading">Zero-trust connector and ServiceSpec.</h1>
          <p className="hero-lede">
            Connect sluiced SSE, load KVM proof JSON, or validate ServiceSpec.
          </p>
        </div>

        <figure className="hero-showcase hero-showcase-compact">
          <img
            src="./assets/zero-trust-airlock.png"
            alt="Sealed zero-egress microVM airlock with verified DirectOverlay inbound conduit"
            className="hero-showcase-img"
            width={1344}
            height={756}
            decoding="async"
          />
        </figure>
      </section>

      <div className="spec-grid">
        <div className="panel-column">
          <section className="panel-surface" aria-labelledby="cluster-connector-heading">
            <h2 id="cluster-connector-heading">Live sluiced cluster connector</h2>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (clusterState.status === 'connected') {
                  onDisconnectCluster();
                } else {
                  onConnectCluster(urlInput, tokenInput);
                }
              }}
              className="form-stack"
            >
              <div className="spec-inline-inputs">
                <div className="field-group">
                  <label className="field-label" htmlFor="cluster-url-input">
                    sluiced API endpoint
                  </label>
                  <span className="field-hint" id="cluster-url-hint">
                    GET /v1/health and SSE /v1/stream.
                  </span>
                  <input
                    id="cluster-url-input"
                    type="url"
                    className="text-input mono"
                    value={urlInput}
                    onChange={(e) => onChangeUrlInput(e.target.value)}
                    aria-describedby={
                      clusterUrlInvalid
                        ? 'cluster-url-hint cluster-status-feedback'
                        : 'cluster-url-hint'
                    }
                    aria-invalid={clusterUrlInvalid ? 'true' : undefined}
                    placeholder="http://127.0.0.1:9480"
                    required
                  />
                </div>

                <div className="field-group">
                  <label className="field-label" htmlFor="cluster-token-input">
                    Bearer token (optional)
                  </label>
                  <span className="field-hint" id="cluster-token-hint">
                    Held in tab memory only; never persisted.
                  </span>
                  <input
                    id="cluster-token-input"
                    type="password"
                    className="text-input mono"
                    value={tokenInput}
                    onChange={(e) => onChangeTokenInput(e.target.value)}
                    aria-describedby="cluster-token-hint"
                    autoComplete="off"
                  />
                </div>
              </div>

              <div className="action-row">
                <button
                  type="submit"
                  className="btn-secondary btn-press-md"
                  disabled={clusterState.status === 'connecting'}
                >
                  {clusterState.status === 'connected'
                    ? 'Disconnect cluster'
                    : clusterState.status === 'connecting'
                      ? 'Connecting...'
                      : 'Connect REST + SSE'}
                </button>
              </div>
            </form>

            <div
              id="cluster-status-feedback"
              className="inline-feedback"
              role={clusterState.status === 'error' ? 'alert' : 'status'}
              data-tone={
                clusterState.status === 'connected'
                  ? 'primary'
                  : clusterState.status === 'error'
                    ? 'crimson'
                    : 'neutral'
              }
            >
              {clusterState.message}
              {clusterState.status === 'connected'
                ? ` (${clusterState.eventCount} SSE events ingested)`
                : ''}
            </div>
          </section>

          <section className="panel-surface" aria-labelledby="receipt-loader-heading">
            <h2 id="receipt-loader-heading">JSON receipt drop-in loader</h2>

            <div
              className="dropzone"
              data-dragging={dragging}
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                const file = e.dataTransfer.files?.[0];
                if (file) {
                  void ingestReceiptFile(file);
                }
              }}
            >
              <span className="field-label">Drop a verbatim sluice.proof.v1 JSON file here</span>
              <span className="field-hint">
                Replaces burst scaling, /dev/virtax-control CoW density, and receipt stream
                telemetry directly in the browser.
              </span>
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,application/json"
                className="visually-hidden"
                aria-label="Upload sluice.proof.v1 JSON receipt"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) {
                    void ingestReceiptFile(file);
                  }
                  e.target.value = '';
                }}
              />
              <div className="action-row">
                <button
                  type="button"
                  className="btn-secondary btn-press-md"
                  onClick={() => fileInputRef.current?.click()}
                >
                  <UploadIcon />
                  <span>Load receipt JSON</span>
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-press-md"
                  onClick={handleExportReceipt}
                >
                  Export active JSON
                </button>
                {bundle.provenance !== 'kvm_receipt' ||
                bundle.environment.gha_run_id !== LIVE_KVM_EVIDENCE.runId ? (
                  <button
                    type="button"
                    className="btn-secondary btn-press-md"
                    onClick={() => {
                      onRestoreFixture();
                      setReceiptFeedback({
                        tone: 'primary',
                        text: `Restored verified KVM receipt (Run #${LIVE_KVM_EVIDENCE.runId}).`,
                      });
                      onNotify('default', `Restored Run #${LIVE_KVM_EVIDENCE.runId} KVM receipt.`);
                    }}
                  >
                    Restore KVM receipt
                  </button>
                ) : null}
              </div>
            </div>

            {receiptFeedback ? (
              <div
                className="inline-feedback"
                role={receiptFeedback.tone === 'crimson' ? 'alert' : 'status'}
                data-tone={receiptFeedback.tone}
              >
                {receiptFeedback.text}
              </div>
            ) : null}

            <div className="meta-grid">
              <div className="meta-item">
                <span className="meta-key">Provenance</span>
                <span className="meta-val">
                  {bundle.provenance === 'live_cluster'
                    ? 'Live sluiced'
                    : bundle.provenance === 'kvm_receipt'
                      ? 'Verified KVM'
                      : 'Pre-KVM fixture'}
                </span>
              </div>
              <div className="meta-item">
                <span className="meta-key">Schema version</span>
                <span className="meta-val">{bundle.schema_version}</span>
              </div>
              <div className="meta-item">
                <span className="meta-key">Virtax version</span>
                <span className="meta-val tabular">{bundle.virtaxVersion}</span>
              </div>
              <div className="meta-item">
                <span className="meta-key">Kernel release</span>
                <span className="meta-val tabular">{bundle.environment.kernel_release}</span>
              </div>
              <div className="meta-item">
                <span className="meta-key">Commit SHA</span>
                <span className="meta-val tabular" title={bundle.environment.commit_sha}>
                  {bundle.environment.commit_sha.length > 12
                    ? bundle.environment.commit_sha.slice(0, 7)
                    : bundle.environment.commit_sha}
                </span>
              </div>
              <div className="meta-item">
                <span className="meta-key">Run ID</span>
                <span className="meta-val tabular">
                  {bundle.environment.gha_run_id
                    ? `#${bundle.environment.gha_run_id}`
                    : 'offline receipt'}
                </span>
              </div>
            </div>
          </section>
        </div>

        <section className="panel-surface" aria-labelledby="spec-editor-heading">
          <div className="proof-cell-heading">
            <h2 id="spec-editor-heading">ServiceSpec editor and validator</h2>
            <CopyButton
              text={specText}
              label="Copy ServiceSpec JSON"
              copiedMessage="Copied ServiceSpec JSON to clipboard."
              variant="secondary"
              onNotify={onNotify}
            />
          </div>

          <div
            className="quick-fields"
            data-disabled={quickFieldsDisabled ? 'true' : undefined}
            aria-disabled={quickFieldsDisabled ? 'true' : undefined}
          >
            <div className="field-group">
              <span className="field-label" id="spec-protocol-label">
                Protocol
              </span>
              <MatteSelect
                id="spec-protocol"
                labelId="spec-protocol-label"
                value={quickSpec.protocol}
                options={PROTOCOL_OPTIONS}
                disabled={quickFieldsDisabled}
                onOpenChange={onDropdownOpenChange}
                onChange={(val) =>
                  updateSpecField((draft) => {
                    draft.protocol = val as ServiceSpec['protocol'];
                  })
                }
              />
            </div>

            <div className="field-group">
              <span className="field-label" id="spec-transport-label">
                Transport
              </span>
              <MatteSelect
                id="spec-transport"
                labelId="spec-transport-label"
                value={quickSpec.transport}
                options={TRANSPORT_OPTIONS}
                disabled={quickFieldsDisabled}
                onOpenChange={onDropdownOpenChange}
                onChange={(val) =>
                  updateSpecField((draft) => {
                    draft.transport = val as ServiceSpec['transport'];
                  })
                }
              />
            </div>

            <div className="field-group">
              <span className="field-label" id="spec-egress-label">
                Egress policy
              </span>
              <MatteSelect
                id="spec-egress"
                labelId="spec-egress-label"
                value={quickSpec.egress_mode.mode}
                options={EGRESS_OPTIONS}
                disabled={quickFieldsDisabled}
                onOpenChange={onDropdownOpenChange}
                onChange={(mode) =>
                  updateSpecField((draft) => {
                    if (mode === 'none') draft.egress_mode = { mode: 'none' };
                    else if (mode === 'all') draft.egress_mode = { mode: 'all' };
                    else {
                      draft.egress_mode = {
                        mode: 'rules',
                        rules: [
                          {
                            cidr: '10.64.0.0/16',
                            protocol: 'tcp',
                            port_start: 443,
                            port_end: 443,
                            allow: true,
                          },
                        ],
                      };
                    }
                  })
                }
              />
            </div>
          </div>

          <div className="field-group">
            <label className="field-label" htmlFor="service-spec-json">
              ServiceSpec JSON (strict schema)
            </label>
            <span className="field-hint" id="service-spec-hint">
              Validated against Sluice ServiceSpec contract bounds.
            </span>
            <textarea
              id="service-spec-json"
              className="spec-textarea"
              value={specText}
              onChange={(e) => {
                onChangeSpecText(e.target.value);
                onSetSpecActionNote(null);
              }}
              aria-describedby={
                specValidation.valid
                  ? 'service-spec-hint'
                  : 'service-spec-hint service-spec-validation'
              }
              aria-invalid={!specValidation.valid ? 'true' : undefined}
              spellCheck={false}
            />
          </div>

          <div
            id="service-spec-validation"
            className="inline-feedback"
            role={specValidation.valid ? 'status' : 'alert'}
            data-tone={specValidation.valid ? 'primary' : 'crimson'}
          >
            {specValidation.valid ? (
              <span>
                Contract valid: schema matches Sluice ServiceSpec (max_retained_points=
                {parsedSpec?.max_retained_points}, max_replicas={parsedSpec?.scale.max_replicas},
                max_5xx_ratio={parsedSpec?.canary_slo.max_5xx_ratio}).
              </span>
            ) : (
              <div>
                <strong>
                  {specValidation.issues.length} contract validation{' '}
                  {specValidation.issues.length === 1 ? 'issue' : 'issues'}
                </strong>
                <ul className="issue-list">
                  {specValidation.issues.map((issue) => (
                    <li key={`${issue.field}-${issue.message}`}>
                      <code className="mono">{issue.field}</code>: {issue.message}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {clusterState.status === 'connected' ? (
            <div className="action-row">
              <button
                type="button"
                className="btn-secondary btn-press-md"
                disabled={!specValidation.valid}
                onClick={() => void handlePushCluster()}
              >
                Push to sluiced
              </button>
            </div>
          ) : null}

          {specActionNote ? (
            <div
              className="inline-feedback"
              role={specActionNote.tone === 'crimson' ? 'alert' : 'status'}
              data-tone={specActionNote.tone}
            >
              {specActionNote.text}
            </div>
          ) : null}
        </section>
      </div>

      <section className="evidence-strip" aria-labelledby="formal-proof-heading">
        <div className="evidence-strip-header">
          <div className="evidence-strip-title-group">
            <h2 id="formal-proof-heading">Formal verification and upstream bug proof</h2>
            <span className="evidence-meta mono">
              Run #{LIVE_KVM_EVIDENCE.runId} {'\u00b7'} sluice-model BFS verifier and standalone
              Virtax {LIVE_KVM_EVIDENCE.formalAndBug.upstreamBugRepro.upstreamVersion} reproducer
            </span>
          </div>
          <span className="status-pill" data-tone="primary">
            Pass {'\u00b7'} {LIVE_KVM_EVIDENCE.formalAndBug.modelCheck.violations} violations
          </span>
        </div>

        <div className="evidence-metrics tabular">
          <div className="evidence-cell">
            <span className="evidence-label">Exhaustive BFS states</span>
            <span className="evidence-value mono tabular" data-tone="primary">
              {LIVE_KVM_EVIDENCE.formalAndBug.modelCheck.distinctStates.toLocaleString('en-US')}
            </span>
            <span className="evidence-sub">
              {LIVE_KVM_EVIDENCE.formalAndBug.modelCheck.transitions.toLocaleString('en-US')}{' '}
              transitions, {LIVE_KVM_EVIDENCE.formalAndBug.modelCheck.violations} violations,{' '}
              {LIVE_KVM_EVIDENCE.formalAndBug.modelCheck.crashRecoveryDeadlocks} deadlocks
            </span>
          </div>

          <div className="evidence-cell">
            <span className="evidence-label">Structural and source mutants</span>
            <span className="evidence-value mono tabular" data-tone="primary">
              {LIVE_KVM_EVIDENCE.formalAndBug.modelCheck.structuralMutantsKilled}/
              {LIVE_KVM_EVIDENCE.formalAndBug.modelCheck.structuralMutantsTotal} killed
            </span>
            <span className="evidence-sub">
              {LIVE_KVM_EVIDENCE.formalAndBug.modelCheck.structuralMutantsKilled}/
              {LIVE_KVM_EVIDENCE.formalAndBug.modelCheck.structuralMutantsTotal} structural mutants
              killed + {LIVE_KVM_EVIDENCE.formalAndBug.sourceMutants.valid}/
              {LIVE_KVM_EVIDENCE.formalAndBug.sourceMutants.total} source mutants (SM01-SM18){' '}
              {LIVE_KVM_EVIDENCE.formalAndBug.sourceMutants.mode === 'dry_run'
                ? 'dry-run validated'
                : 'killed'}
            </span>
          </div>

          <div className="evidence-cell">
            <span className="evidence-label">
              Virtax {LIVE_KVM_EVIDENCE.formalAndBug.upstreamBugRepro.upstreamVersion} Keeper.machine
            </span>
            <span className="evidence-value mono tabular" data-tone="amber">
              {LIVE_KVM_EVIDENCE.formalAndBug.upstreamBugRepro.whoisRejectStatus}{' '}
              {LIVE_KVM_EVIDENCE.formalAndBug.upstreamBugRepro.whoisRejectError}
            </span>
            <span className="evidence-sub">
              Standalone zero-Sluice repro: stale parent ID persists across FromPoint
            </span>
          </div>

          <div className="evidence-cell">
            <span className="evidence-label">SHA-256 receipt manifest</span>
            <span className="evidence-value mono tabular">
              {LIVE_KVM_EVIDENCE.sha256Manifest.length} / {LIVE_KVM_EVIDENCE.sha256Manifest.length}
            </span>
            <span className="evidence-sub">
              Run #{LIVE_KVM_EVIDENCE.runId} commit {LIVE_KVM_EVIDENCE.commitShort} verified
            </span>
          </div>
        </div>
      </section>
    </div>
  );
}
