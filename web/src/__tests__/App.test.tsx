import { fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { MAX_RECEIPT_FILE_BYTES } from '../lib/receiptLoader';

describe('Sluice Operator Workbench', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
  });

  it('renders Live Cutover hero, Verified KVM Run #51893274661 badge, eBPF TCX packet proof, and clean prose without internal jargon', () => {
    const { container } = render(<App />);
    expect(
      screen.getByRole('heading', { level: 1, name: /Zero-drop ingress for Virtax\./i }),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Cutover v2 → v1/i })).toBeInTheDocument();
    expect(container.querySelector('.topbar .provenance-status')).toHaveTextContent(
      'Verified KVM · Run #51893274661',
    );
    expect(container.querySelector('.topbar .provenance-status')).toHaveAttribute(
      'data-provenance',
      'kvm_receipt',
    );
    expect(container.querySelector('.mobile-provenance-bar')).toHaveTextContent(
      'Verified KVM · Run #51893274661',
    );

    // Tab 1 Kernel eBPF TCX packet proof strip (with Run #51893274661 provenance)
    expect(
      screen.getByRole('heading', { level: 2, name: /Kernel eBPF TCX packet proof/i }),
    ).toBeInTheDocument();
    expect(container.querySelector('.evidence-strip .evidence-meta')).toHaveTextContent(
      'Run #51893274661',
    );
    expect(screen.getByText('Stock kernel TCP RSTs')).toBeInTheDocument();
    expect(screen.getByText('40')).toBeInTheDocument();
    expect(screen.getByText('Sluice kernel TCP RSTs')).toBeInTheDocument();
    expect(screen.getByText('8 links')).toBeInTheDocument();
    expect(screen.getByText('10 rounds')).toBeInTheDocument();

    // Tab 1 console CoW savings label (not CoW shared) and topology ms / ok units (F-3, F-5)
    const telemetry = screen.getByLabelText('Console telemetry summary');
    expect(within(telemetry).getByText('CoW savings')).toBeInTheDocument();
    expect(within(telemetry).queryByText('CoW shared')).not.toBeInTheDocument();
    const topoSvg = container.querySelector('.topology-diagram')!;
    const topoTexts = Array.from(topoSvg.querySelectorAll('text')).map((n) => n.textContent?.trim());
    expect(topoTexts).toContain('50 ok');
    expect(topoTexts).toContain('176.5 ms');
    expect(topoTexts).toContain('178.6 ms');
    expect(topoTexts).not.toContain('176.5');
    expect(topoTexts).not.toContain('178.6');
    expect(topoTexts).not.toContain('50');

    // Zero internal jargon leaks in rendered DOM
    const bodyText = container.textContent ?? '';
    expect(bodyText).not.toContain('pre_kvm_fixture');
    expect(bodyText).not.toContain('GHA');
    expect(bodyText).not.toContain('deny_unknown_fields');
    expect(bodyText).not.toContain('Unbroken emerald');
    expect(bodyText).not.toContain('Crimson TCP RST');

    // Duplicate .pipeline-bar pruned
    expect(container.querySelector('.pipeline-bar')).toBeNull();

    // Exact 50-bar continuity strips
    const stockStrip = screen.getByRole('img', { name: /Stock vx route 50-cutover continuity strip/i });
    const sluiceStrip = screen.getByRole('img', { name: /Sluice Hitless 50-cutover continuity strip/i });
    expect(stockStrip.querySelectorAll('rect')).toHaveLength(50);
    expect(sluiceStrip.querySelectorAll('rect')).toHaveLength(50);
  });

  it('switches to Stock vx route with genuine stock-only logs, zero warm forks, and Cutover label, then performs hitless cutover and burst', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: 'Stock vx route' }));
    expect(screen.getByText('Ungraceful swap (TCP RST)')).toBeInTheDocument();
    expect(screen.getByText('VX_ROUTE')).toBeInTheDocument();
    const telemetry = screen.getByLabelText('Console telemetry summary');
    expect(within(telemetry).getByText('Cutover')).toBeInTheDocument();
    expect(within(telemetry).queryByText('ArcSwap')).not.toBeInTheDocument();
    expect(screen.queryByText('ARC_SWAP')).not.toBeInTheDocument();
    expect(screen.queryByText('HOLD_GATE')).not.toBeInTheDocument();
    expect(screen.queryByText('mch_burst_01')).not.toBeInTheDocument();
    expect(screen.queryByText('mch_burst_02')).not.toBeInTheDocument();
    expect(screen.getByText(/\$ vx port route prt_payments_grpc --to mch_blue_01:net_payments_prod:8080/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Sluice Hitless' }));
    await user.click(screen.getByRole('button', { name: /Cutover v2 → v1/i }));
    expect(screen.getByText(/51 rolling cutovers/i)).toBeInTheDocument();
    expect(screen.getByText('Draining v2 (0 drops)')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Cutover v1 → v2/i })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '300 RPS Burst' }));
    expect(screen.getByText('mch_burst_03')).toBeInTheDocument();
    expect(
      screen.getByText(/\$ sluice bench --url http:\/\/127\.0\.0\.1:8080\/work --requests 300/i),
    ).toBeInTheDocument();
  });

  it('switches across all 3 tabs with click and keyboard arrows, shows live P2 + P6 Nginx proof and Tab 3 formal/upstream bug proof', async () => {
    const user = userEvent.setup();
    render(<App />);

    const burstTab = screen.getByRole('tab', { name: 'Burst & CoW Proof' });
    await user.click(burstTab);
    expect(
      screen.getByRole('heading', { name: /Physical CoW memory density/i }),
    ).toBeInTheDocument();
    expect(screen.getByText('178.56 ms')).toBeInTheDocument();
    expect(screen.getByText('7.0x')).toBeInTheDocument();
    expect(screen.getByText(/1,255\.4 ms p50/i)).toBeInTheDocument();
    expect(
      screen.getByText(/Physical RAM held \(78\.1% CoW savings vs 755 MiB unshared\)/i),
    ).toBeInTheDocument();
    expect(screen.getByText('1,280 MiB')).toBeInTheDocument();
    expect(screen.getByText('165 MiB')).toBeInTheDocument();
    expect(screen.getByText('mch_a175a7e220826efa2b92')).toBeInTheDocument();
    expect(screen.getByText('Ready replicas')).toBeInTheDocument();

    // Tab 2 Unmodified nginx/1.31.11 P6 proof strip (with Run #51893274661 provenance)
    expect(
      screen.getByRole('heading', { level: 2, name: /Unmodified nginx\/1\.31\.11 P6 proof/i }),
    ).toBeInTheDocument();
    expect(screen.getByText(/Run #51893274661 · Official nginx:alpine digest/i)).toBeInTheDocument();
    expect(screen.getByText('199,414')).toBeInTheDocument();
    expect(screen.getByText('40 / 40')).toBeInTheDocument();
    expect(screen.getByText('107.2 MiB')).toBeInTheDocument();
    expect(screen.getByText(/1,024 MiB logical \(89\.5% shared/i)).toBeInTheDocument();

    burstTab.focus();
    await user.keyboard('{ArrowRight}');
    expect(
      screen.getByRole('heading', { level: 1, name: /Zero-trust connector and ServiceSpec\./i }),
    ).toBeInTheDocument();

    // Tab 3 Formal verification and upstream bug proof strip (honest dry-run distinction)
    expect(
      screen.getByRole('heading', {
        level: 2,
        name: /Formal verification and upstream bug proof/i,
      }),
    ).toBeInTheDocument();
    expect(screen.getByText('189,545')).toBeInTheDocument();
    expect(screen.getByText('24/24 killed')).toBeInTheDocument();
    expect(
      screen.getByText(/24\/24 structural mutants killed \+ 18\/18 source mutants \(SM01-SM18\) dry-run validated/i),
    ).toBeInTheDocument();
    expect(screen.getByText('403 spoofed_machine_id')).toBeInTheDocument();
    expect(screen.getByText(/Virtax v0\.1\.20 Keeper\.machine/i)).toBeInTheDocument();

    // Single Apply spec CTA in topbar, no duplicate bottom button or preset bar
    expect(screen.getByRole('button', { name: 'Apply spec' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Apply to workbench' })).not.toBeInTheDocument();
    expect(screen.queryByRole('group', { name: 'ServiceSpec presets' })).not.toBeInTheDocument();
    expect(screen.getByText('7.0.0-1024-azure')).toBeInTheDocument();
    expect(screen.getByText('47809f5')).toBeInTheDocument();
    expect(screen.getByText('#51893274661')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Apply spec' }));
    expect(screen.getByText(/Applied "payments-grpc"/i)).toBeInTheDocument();

    const specEditor = screen.getByRole('textbox', { name: /ServiceSpec JSON/i });
    await user.clear(specEditor);
    await user.click(specEditor);
    await user.paste('{"name":""}');
    expect(screen.getByText(/contract validation/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Apply spec' })).toBeDisabled();
  });

  it('renders emerald passing badges for all 6 live KVM verification proofs and expands details', async () => {
    const user = userEvent.setup();
    const { container } = render(<App />);

    await user.click(screen.getByRole('tab', { name: 'Burst & CoW Proof' }));
    const pills = container.querySelectorAll('.verification-list .status-pill');
    expect(pills).toHaveLength(6);
    pills.forEach((pill) => {
      expect(pill.getAttribute('data-tone')).toBe('primary');
    });

    const spoofBtn = screen.getByRole('button', { name: /Hosted\.WhoIs cross-VM spoof probe/i });
    await user.click(spoofBtn);
    expect(screen.getByText(/spoof_error=spoofed_machine_id/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /Run proof suite/i }));
    expect(screen.getByRole('heading', { name: /Warm-point burst scaling/i })).toBeInTheDocument();
  });

  it('switches active Virtax service via custom matte ServiceDropdown without raw select elements', async () => {
    const user = userEvent.setup();
    const { container } = render(<App />);

    expect(container.querySelectorAll('select')).toHaveLength(0);

    const trigger = screen.getByRole('button', { name: /Active Virtax service/i });
    await user.click(trigger);

    const listbox = screen.getByRole('listbox', { name: /Active Virtax service/i });
    expect(listbox).toBeInTheDocument();

    const ledgerOpt = screen.getByRole('option', { name: /ledger-ws/i });
    await user.pointer({ target: ledgerOpt, keys: '[MouseLeft]' });

    expect(screen.getByText(/\$ sluice cutover ledger-ws --to v1/i)).toBeInTheDocument();
  });

  it('renders live SVG packet-flow topology and filters #1c1c1c console receipts across All/Drain/WhoIs/Kernel', async () => {
    const user = userEvent.setup();
    render(<App />);

    const desktopTopology = screen.getByRole('img', {
      name: /Live Virtax packet-flow and replica drain topology diagram/i,
    });
    expect(desktopTopology).toBeInTheDocument();
    const mobileTopology = screen.getByRole('group', {
      name: desktopTopology.getAttribute('aria-label')!,
    });
    expect(mobileTopology).toBeInTheDocument();
    expect(mobileTopology).not.toHaveAttribute('aria-hidden');
    expect(screen.getByText('Hitless steady (0 drops)')).toBeInTheDocument();

    // Disconnected KVM receipt mode shows calm static KVM receipt label instead of a no-op Pause button
    expect(screen.queryByRole('button', { name: 'Pause flow' })).not.toBeInTheDocument();
    expect(screen.getByText('KVM receipt')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Kernel' }));
    expect(screen.getByText('COW_IOCTL')).toBeInTheDocument();
    expect(screen.getByText('EBPF_DROP')).toBeInTheDocument();
    expect(screen.queryByText('ARC_SWAP')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'All' }));
    await user.click(screen.getByRole('button', { name: 'Stock vx route' }));
    expect(screen.getByText('Ungraceful swap (TCP RST)')).toBeInTheDocument();
  });

  it('uses custom matte selectors in Zero-Trust & Spec and triggers CopyButton checkmark state', async () => {
    const user = userEvent.setup();
    render(<App />);

    const copyBtn = screen.getByRole('button', { name: /Copy Sluice CLI command/i });
    await user.click(copyBtn);
    expect(screen.getByText('Copied')).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: 'Zero-Trust & Spec' }));
    const protocolTrigger = screen.getByRole('button', { name: /Protocol/i });
    await user.click(protocolTrigger);
    const http1Opt = screen.getByRole('option', { name: 'http1' });
    await user.pointer({ target: http1Opt, keys: '[MouseLeft]' });

    const specEditor = screen.getByRole('textbox', { name: /ServiceSpec JSON/i }) as HTMLTextAreaElement;
    expect(specEditor.value).toContain('"protocol": "http1"');
  });

  it('rejects receipt uploads exceeding 5 MiB before calling file.text() and rejects malformed Path 2 bundles', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('tab', { name: 'Zero-Trust & Spec' }));
    const fileInput = screen.getByLabelText(/Upload sluice\.proof\.v1 JSON receipt/i);

    const hugeFile = new File(['{}'], 'oversized.json', { type: 'application/json' });
    Object.defineProperty(hugeFile, 'size', { value: MAX_RECEIPT_FILE_BYTES + 1024 });
    const textSpy = vi.fn().mockResolvedValue('{}');
    Object.defineProperty(hugeFile, 'text', { value: textSpy });

    fireEvent.change(fileInput, { target: { files: [hugeFile] } });
    expect(textSpy).not.toHaveBeenCalled();
    expect((await screen.findAllByText(/exceeds the 5 MiB limit/i)).length).toBeGreaterThan(0);

    const malformedFile = new File(
      [JSON.stringify({ provenance: 'kvm_receipt', cutover: {}, burst: {}, cow: {}, verification: [] })],
      'malformed.json',
      { type: 'application/json' },
    );
    Object.defineProperty(malformedFile, 'text', {
      value: () =>
        Promise.resolve(
          JSON.stringify({ provenance: 'kvm_receipt', cutover: {}, burst: {}, cow: {}, verification: [] }),
        ),
    });
    fireEvent.change(fileInput, { target: { files: [malformedFile] } });
    expect((await screen.findAllByText(/Invalid WorkbenchBundle receipt/i)).length).toBeGreaterThan(0);
  });

  it('retains Pre-KVM fixture styling only when uploading an older fixture and restores verified KVM receipt cleanly', async () => {
    const user = userEvent.setup();
    const { container } = render(<App />);

    await user.click(screen.getByRole('tab', { name: 'Zero-Trust & Spec' }));
    const fileInput = screen.getByLabelText(/Upload sluice\.proof\.v1 JSON receipt/i);

    const legacyFixture = {
      schema_version: 'sluice.proof.v1',
      suite: 'local-fixture',
      passed: true,
      generated_at_rfc3339: '2026-12-20T00:00:00Z',
      environment: {
        virtax_version: '0.1.20',
        kernel_release: '7.0.0-1024-azure-pending-kvm',
        cpu_count: 4,
        memory_bytes: 17179869184,
        commit_sha: 'pre-kvm-fixture',
      },
      summary: { service: 'payments-grpc', p50_warm_fork_ms: 214, p50_cold_oci_ms: 1271 },
      checks: [],
      cow_snapshots: [],
      drops_snapshots: [],
      events: [],
    };

    const legacyFile = new File([JSON.stringify(legacyFixture)], 'legacy-fixture.json', {
      type: 'application/json',
    });
    Object.defineProperty(legacyFile, 'text', {
      value: () => Promise.resolve(JSON.stringify(legacyFixture)),
    });

    fireEvent.change(fileInput, { target: { files: [legacyFile] } });
    expect((await screen.findAllByText('Pre-KVM fixture')).length).toBeGreaterThan(0);
    expect(container.querySelector('.topbar .provenance-status')).toHaveAttribute(
      'data-provenance',
      'pre_kvm_fixture',
    );

    await user.click(screen.getByRole('button', { name: /Restore KVM receipt/i }));
    expect(container.querySelector('.topbar .provenance-status')).toHaveTextContent(
      'Verified KVM · Run #51893274661',
    );
    expect(container.querySelector('.topbar .provenance-status')).toHaveAttribute(
      'data-provenance',
      'kvm_receipt',
    );
  });
});
