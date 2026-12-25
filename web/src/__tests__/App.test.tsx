import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { App } from '../App';

describe('Sluice Operator Workbench', () => {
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
});
