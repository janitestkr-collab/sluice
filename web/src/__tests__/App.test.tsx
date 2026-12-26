import { fireEvent, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { MAX_RECEIPT_FILE_BYTES } from '../lib/receiptLoader';

describe('Sluice Operator Workbench', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
  });

  it('renders Live Cutover hero, v1 100% -> Cutover v1 -> v2 CTA, and clean prose provenance without internal jargon', () => {
    const { container } = render(<App />);
    expect(
      screen.getByRole('heading', { level: 1, name: /Zero-drop ingress for Virtax\./i }),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Cutover v1 → v2/i })).toBeInTheDocument();
    expect(container.querySelector('.topbar .provenance-status')).toHaveTextContent(
      'Pre-KVM fixture',
    );
    expect(container.querySelector('.mobile-provenance-bar')).toHaveTextContent('Pre-KVM fixture');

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
    expect(screen.getByText(/\$ vx port route prt_payments_grpc --to mch_green_01:net_payments_prod:8080/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Sluice Hitless' }));
    await user.click(screen.getByRole('button', { name: /Cutover v1 → v2/i }));
    expect(screen.getByText(/51 rolling cutovers/i)).toBeInTheDocument();
    expect(screen.getByText('Draining v1 (0 drops)')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Cutover v2 → v1/i })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '300 RPS Burst' }));
    expect(screen.getByText('mch_burst_03')).toBeInTheDocument();
    expect(
      screen.getByText(/\$ sluice bench --url http:\/\/127\.0\.0\.1:8080\/work --requests 300/i),
    ).toBeInTheDocument();
  });

  it('switches across all 3 tabs with click and keyboard arrows, shows reconciled 6-row CoW math, and uses single top-right Apply spec CTA', async () => {
    const user = userEvent.setup();
    render(<App />);

    const burstTab = screen.getByRole('tab', { name: 'Burst & CoW Proof' });
    await user.click(burstTab);
    expect(
      screen.getByRole('heading', { name: /Physical CoW memory density/i }),
    ).toBeInTheDocument();
    expect(screen.getByText('3,072 MiB')).toBeInTheDocument();
    expect(screen.getByText('640 MiB')).toBeInTheDocument();
    expect(screen.getByText('mch_burst_05')).toBeInTheDocument();
    expect(screen.getByText('Ready replicas')).toBeInTheDocument();

    burstTab.focus();
    await user.keyboard('{ArrowRight}');
    expect(
      screen.getByRole('heading', { level: 1, name: /Zero-trust connector and ServiceSpec\./i }),
    ).toBeInTheDocument();

    // Single Apply spec CTA in topbar, no duplicate bottom button or preset bar
    expect(screen.getByRole('button', { name: 'Apply spec' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Apply to workbench' })).not.toBeInTheDocument();
    expect(screen.queryByRole('group', { name: 'ServiceSpec presets' })).not.toBeInTheDocument();
    expect(screen.getByText('7.0.0-1024-azure-pending-kvm')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Apply spec' }));
    expect(screen.getByText(/Applied "payments-grpc"/i)).toBeInTheDocument();

    const specEditor = screen.getByRole('textbox', { name: /ServiceSpec JSON/i });
    await user.clear(specEditor);
    await user.click(specEditor);
    await user.paste('{"name":""}');
    expect(screen.getByText(/contract validation/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Apply spec' })).toBeDisabled();
  });

  it('renders emerald passing badges for all 4 verification proofs and expands details', async () => {
    const user = userEvent.setup();
    const { container } = render(<App />);

    await user.click(screen.getByRole('tab', { name: 'Burst & CoW Proof' }));
    const pills = container.querySelectorAll('.verification-list .status-pill');
    expect(pills).toHaveLength(4);
    pills.forEach((pill) => {
      expect(pill.getAttribute('data-tone')).toBe('primary');
    });

    const spoofBtn = screen.getByRole('button', { name: /Hosted\.WhoIs spoof probe/i });
    await user.click(spoofBtn);
    expect(screen.getByText(/beacon_spoof_rejected403=1/i)).toBeInTheDocument();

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

    expect(screen.getByText(/\$ sluice cutover ledger-ws --to v2/i)).toBeInTheDocument();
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

    // Disconnected pre-KVM fixture mode shows calm static label instead of a no-op Pause button
    expect(screen.queryByRole('button', { name: 'Pause flow' })).not.toBeInTheDocument();
    expect(screen.getByText('Fixture static')).toBeInTheDocument();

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
});
