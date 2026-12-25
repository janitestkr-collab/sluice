import { useRef, useState } from 'react';
import { SERVICE_PRESETS } from '../data/presets';
import { useSlidingCapsule } from '../lib/motion';
import { parseReceiptJson } from '../lib/receiptLoader';
import {
  validateServiceSpecJson,
  type SpecValidationResult,
} from '../lib/specValidator';
import type { ServiceSpec, WorkbenchBundle } from '../types/sluice';
import { CopyButton } from './CopyButton';
import { UploadIcon } from './Icons';
import { MatteSelect, type DropdownOption } from './ServiceDropdown';

export interface ClusterConnectionState {
  status: 'disconnected' | 'connecting' | 'connected' | 'error';
  url: string;
  message: string;
  eventCount: number;
}

interface ZeroTrustSpecTabProps {
  bundle: WorkbenchBundle;
  specText: string;
  specValidation: SpecValidationResult;
  clusterState: ClusterConnectionState;
  onChangeSpecText: (next: string) => void;
  onApplySpec: (spec: ServiceSpec) => void;
  onConnectCluster: (url: string, token: string) => void;
  onDisconnectCluster: () => void;
  onPushSpecToCluster: (spec: ServiceSpec) => Promise<{ ok: boolean; error?: string }>;
  onLoadReceiptBundle: (bundle: WorkbenchBundle) => void;
  onRestoreFixture: () => void;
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
  specText,
  specValidation,
  clusterState,
  onChangeSpecText,
  onApplySpec,
  onConnectCluster,
  onDisconnectCluster,
  onPushSpecToCluster,
  onLoadReceiptBundle,
  onRestoreFixture,
}: ZeroTrustSpecTabProps) {
  const [urlInput, setUrlInput] = useState(clusterState.url);
  const [tokenInput, setTokenInput] = useState('');
  const [receiptFeedback, setReceiptFeedback] = useState<{
    tone: 'neutral' | 'primary' | 'crimson';
    text: string;
  } | null>(null);
  const [specActionNote, setSpecActionNote] = useState<{
    tone: 'primary' | 'crimson';
    text: string;
  } | null>(null);
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const presetTrackRef = useRef<HTMLDivElement | null>(null);

  const parsedSpec = specValidation.parsed;
  useSlidingCapsule(presetTrackRef, parsedSpec?.name ?? 'payments-grpc');

  function handlePresetSelect(presetKey: string) {
    const preset = SERVICE_PRESETS[presetKey];
    if (!preset) return;
    onChangeSpecText(JSON.stringify(preset, null, 2));
    setSpecActionNote(null);
  }

  function updateSpecField(mutator: (draft: ServiceSpec) => void) {
    const current = specValidation.parsed;
    if (!current) return;
    const next = structuredClone(current);
    mutator(next);
    onChangeSpecText(JSON.stringify(next, null, 2));
    setSpecActionNote(null);
  }

  async function ingestReceiptFile(file: File) {
    const text = await file.text();
    const result = parseReceiptJson(text);
    if (!result.ok || !result.bundle) {
      setReceiptFeedback({
        tone: 'crimson',
        text: result.error ?? 'Failed to parse JSON receipt.',
      });
      return;
    }
    onLoadReceiptBundle(result.bundle);
    setReceiptFeedback({
      tone: 'primary',
      text: `Loaded ${file.name} (${result.bundle.provenance}, ${result.bundle.schema_version}).`,
    });
  }

  function handleExportReceipt() {
    const payload = JSON.stringify(bundle.rawProof ?? bundle, null, 2);
    const blob = new Blob([payload], { type: 'application/json' });
    const href = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = href;
    a.download = `sluice-receipt-${bundle.service}.json`;
    a.click();
    URL.revokeObjectURL(href);
  }

  async function handlePushCluster() {
    const check = validateServiceSpecJson(specText);
    if (!check.valid || !check.parsed) {
      setSpecActionNote({
        tone: 'crimson',
        text: 'Fix ServiceSpec contract validation issues before pushing to sluiced.',
      });
      return;
    }
    const res = await onPushSpecToCluster(check.parsed);
    if (res.ok) {
      setSpecActionNote({
        tone: 'primary',
        text: `Applied ServiceSpec "${check.parsed.name}" to ${clusterState.url}.`,
      });
    } else {
      setSpecActionNote({
        tone: 'crimson',
        text: res.error ?? 'Cluster rejected ServiceSpec.',
      });
    }
  }

  return (
    <div className="tab-panel-inner">
      <section className="hero-header" aria-labelledby="spec-tab-heading">
        <h1 id="spec-tab-heading">Zero-trust connector and ServiceSpec.</h1>
        <p className="hero-lede">
          Connect a live sluiced daemon over REST and SSE /v1/stream, drop in verbatim KVM proof
          JSON, or validate declarative ServiceSpec contracts.
        </p>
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
              <div className="field-group">
                <label className="field-label" htmlFor="cluster-url-input">
                  sluiced API endpoint
                </label>
                <span className="field-hint" id="cluster-url-hint">
                  Queries GET /v1/health and subscribes to SSE /v1/stream.
                </span>
                <input
                  id="cluster-url-input"
                  type="url"
                  className="text-input mono"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  aria-describedby="cluster-url-hint"
                  placeholder="http://127.0.0.1:9480"
                  required
                />
              </div>

              <div className="field-group">
                <label className="field-label" htmlFor="cluster-token-input">
                  Bearer token (optional)
                </label>
                <span className="field-hint" id="cluster-token-hint">
                  Held in memory for this tab only and never written to browser storage.
                </span>
                <input
                  id="cluster-token-input"
                  type="password"
                  className="text-input mono"
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  aria-describedby="cluster-token-hint"
                  autoComplete="off"
                />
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
                {bundle.provenance !== 'pre_kvm_fixture' ? (
                  <button
                    type="button"
                    className="btn-secondary btn-press-md"
                    onClick={() => {
                      onRestoreFixture();
                      setReceiptFeedback({
                        tone: 'neutral',
                        text: 'Restored bundled pre_kvm_fixture receipt.',
                      });
                    }}
                  >
                    Restore pre-KVM fixture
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
                <span className="meta-val">{bundle.provenance}</span>
              </div>
              <div className="meta-item">
                <span className="meta-key">Schema version</span>
                <span className="meta-val">{bundle.schema_version}</span>
              </div>
              <div className="meta-item">
                <span className="meta-key">Virtax version</span>
                <span className="meta-val">{bundle.environment.virtax_version}</span>
              </div>
              <div className="meta-item">
                <span className="meta-key">Kernel release</span>
                <span className="meta-val">{bundle.environment.kernel_release}</span>
              </div>
              <div className="meta-item">
                <span className="meta-key">Commit SHA</span>
                <span className="meta-val">{bundle.environment.commit_sha}</span>
              </div>
              <div className="meta-item">
                <span className="meta-key">GHA run ID</span>
                <span className="meta-val">{bundle.environment.gha_run_id ?? 'none (fixture)'}</span>
              </div>
            </div>
          </section>
        </div>

        <section className="panel-surface" aria-labelledby="spec-editor-heading">
          <div className="proof-cell-heading">
            <h2 id="spec-editor-heading">ServiceSpec editor and validator</h2>
            <CopyButton text={specText} label="Copy ServiceSpec JSON" variant="secondary" />
          </div>

          <div
            ref={presetTrackRef}
            className="segmented-control capsule-track preset-track"
            role="group"
            aria-label="ServiceSpec presets"
          >
            {Object.keys(SERVICE_PRESETS).map((key) => (
              <button
                key={key}
                type="button"
                className="segment-btn btn-press-md"
                aria-pressed={parsedSpec?.name === key}
                onClick={() => handlePresetSelect(key)}
              >
                {key}
              </button>
            ))}
          </div>

          {parsedSpec ? (
            <div className="quick-fields">
              <div className="field-group">
                <span className="field-label" id="spec-protocol-label">
                  Protocol
                </span>
                <MatteSelect
                  id="spec-protocol"
                  labelId="spec-protocol-label"
                  value={parsedSpec.protocol}
                  options={PROTOCOL_OPTIONS}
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
                  value={parsedSpec.transport}
                  options={TRANSPORT_OPTIONS}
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
                  value={parsedSpec.egress_mode.mode}
                  options={EGRESS_OPTIONS}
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
          ) : null}

          <div className="field-group">
            <label className="field-label" htmlFor="service-spec-json">
              ServiceSpec JSON (deny_unknown_fields)
            </label>
            <span className="field-hint" id="service-spec-hint">
              Mirrors crates/sluice-proto/src/types.rs ServiceSpec::validate() bounds.
            </span>
            <textarea
              id="service-spec-json"
              className="spec-textarea"
              value={specText}
              onChange={(e) => {
                onChangeSpecText(e.target.value);
                setSpecActionNote(null);
              }}
              aria-describedby="service-spec-hint"
              aria-invalid={!specValidation.valid}
              spellCheck={false}
            />
          </div>

          <div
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

          <div className="action-row">
            <button
              type="button"
              className="btn-secondary btn-press-md"
              disabled={!specValidation.valid || !parsedSpec}
              onClick={() => {
                if (!parsedSpec) return;
                onApplySpec(parsedSpec);
                setSpecActionNote({
                  tone: 'primary',
                  text: `Applied "${parsedSpec.name}" (${parsedSpec.transport}) to local workbench views.`,
                });
              }}
            >
              Apply to workbench
            </button>

            {clusterState.status === 'connected' ? (
              <button
                type="button"
                className="btn-secondary btn-press-md"
                disabled={!specValidation.valid}
                onClick={() => void handlePushCluster()}
              >
                Push to sluiced
              </button>
            ) : null}
          </div>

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
    </div>
  );
}
