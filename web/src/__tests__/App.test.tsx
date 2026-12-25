import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it } from 'vitest';
import { App } from '../App';

describe('Sluice Operator Workbench', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
  });
  it('renders Live Cutover hero, single Cutover v1 -> v2 CTA, and honest pre_kvm_fixture provenance', () => {
    render(<App />);
    expect(
      screen.getByRole('heading', { level: 1, name: /Zero-drop ingress for Virtax\./i }),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Cutover v1 → v2/i })).toBeInTheDocument();
    expect(screen.getByText(/Pre-KVM fixture/i)).toBeInTheDocument();
    expect(screen.getByText(/pre_kvm_fixture/i)).toBeInTheDocument();
  });

  it('flips between Stock vx route and Sluice Hitless and triggers live cutover + burst scenarios', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: 'Stock vx route' }));
    expect(screen.getByText(/VX_ROUTE/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Sluice Hitless' }));
    await user.click(screen.getByRole('button', { name: /Cutover v1 → v2/i }));
    expect(screen.getByText(/51 rolling cutovers/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '300 RPS Burst' }));
    expect(screen.getByText('mch_burst_03')).toBeInTheDocument();
  });

  it('switches across all 3 tabs with click and keyboard arrows and validates ServiceSpec live', async () => {
    const user = userEvent.setup();
    render(<App />);

    const burstTab = screen.getByRole('tab', { name: 'Burst & CoW Proof' });
    await user.click(burstTab);
    expect(
      screen.getByRole('heading', { name: /Physical CoW memory density/i }),
    ).toBeInTheDocument();
    expect(screen.getByText('3,072 MiB')).toBeInTheDocument();
    expect(screen.getByText('640 MiB')).toBeInTheDocument();

    burstTab.focus();
    await user.keyboard('{ArrowRight}');
    expect(
      screen.getByRole('heading', { level: 1, name: /Zero-trust connector and ServiceSpec\./i }),
    ).toBeInTheDocument();

    const specEditor = screen.getByRole('textbox', { name: /ServiceSpec JSON/i });
    await user.clear(specEditor);
    await user.click(specEditor);
    await user.paste('{"name":""}');
    expect(screen.getByText(/contract validation/i)).toBeInTheDocument();
  });

  it('expands Zero-Trust verification details and keeps Proof Suite interactive', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('tab', { name: 'Burst & CoW Proof' }));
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

    expect(screen.getByText(/\$ sluice cutover ledger-ws/i)).toBeInTheDocument();
  });

  it('renders live SVG packet-flow topology and filters #141816 console receipts across All/Drain/WhoIs/Kernel', async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(
      screen.getByRole('img', { name: /Live Virtax packet-flow and replica drain topology diagram/i }),
    ).toBeInTheDocument();
    expect(screen.getByText(/Unbroken emerald flow, amber drain/i)).toBeInTheDocument();

    const pauseBtn = screen.getByRole('button', { name: 'Pause flow' });
    await user.click(pauseBtn);
    expect(screen.getByRole('button', { name: 'Resume flow' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Kernel' }));
    expect(screen.getByText('COW_IOCTL')).toBeInTheDocument();
    expect(screen.getByText('EBPF_DROP')).toBeInTheDocument();
    expect(screen.queryByText('ARC_SWAP')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'All' }));
    await user.click(screen.getByRole('button', { name: 'Stock vx route' }));
    expect(screen.getByText(/Crimson TCP RST drops/i)).toBeInTheDocument();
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
});
