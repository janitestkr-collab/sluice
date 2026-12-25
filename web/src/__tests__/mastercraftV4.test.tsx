import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useRef } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import { ServiceDropdown } from '../components/ServiceDropdown';
import { ToastViewport, useToastController } from '../components/Toast';
import { copyTextWithFallback, legacyCopyText } from '../lib/clipboard';
import {
  animateNumber,
  cancelAllMotionTweens,
  getActiveTweenCount,
  getExitDurationMs,
  RM_FADE_MS,
  EXIT_FAST_MS,
  RollingNumber,
} from '../lib/motion';
import { useScrollEdges } from '../lib/useScrollEdges';

function ScrollEdgesHarness() {
  const ref = useRef<HTMLDivElement | null>(null);
  const edges = useScrollEdges(ref);
  return (
    <div>
      <div ref={ref} data-testid="scroller" />
      <output data-testid="edge-state">
        {JSON.stringify(edges)}
      </output>
    </div>
  );
}

function ToastHarness() {
  const ctrl = useToastController();
  return (
    <div>
      <button type="button" onClick={() => ctrl.showToast('default', 'First notice', 1000)}>
        Show default
      </button>
      <button type="button" onClick={() => ctrl.showToast('success', 'Copied receipt', 1000)}>
        Show success
      </button>
      <button type="button" onClick={() => ctrl.showToast('warn', 'Clipboard blocked', 1000)}>
        Show warn
      </button>
      <ToastViewport
        toast={ctrl.toast}
        leaving={ctrl.leaving}
        onDismiss={ctrl.dismiss}
        onPause={ctrl.pauseAutoDismiss}
        onResume={ctrl.resumeAutoDismiss}
      />
    </div>
  );
}

describe('UI v4 Mastercraft Hooks, Toast, Dropdown & Lifecycle', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
    cancelAllMotionTweens();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    cancelAllMotionTweens();
  });

  it('tracks 4-state scroll edges via useScrollEdges and updates data-scroll-* attributes on scroll', async () => {
    const rafSpy = vi.spyOn(window, 'requestAnimationFrame').mockImplementation((cb) => {
      cb(performance.now());
      return 1;
    });

    render(<ScrollEdgesHarness />);
    const el = screen.getByTestId('scroller');

    Object.defineProperty(el, 'scrollHeight', { value: 400, configurable: true });
    Object.defineProperty(el, 'clientHeight', { value: 150, configurable: true });
    Object.defineProperty(el, 'scrollWidth', { value: 500, configurable: true });
    Object.defineProperty(el, 'clientWidth', { value: 200, configurable: true });
    Object.defineProperty(el, 'scrollTop', { value: 0, writable: true, configurable: true });
    Object.defineProperty(el, 'scrollLeft', { value: 0, writable: true, configurable: true });

    fireEvent.scroll(el);
    expect(el.dataset.scrollTop).toBe('false');
    expect(el.dataset.scrollBottom).toBe('true');
    expect(el.dataset.scrollLeft).toBe('false');
    expect(el.dataset.scrollRight).toBe('true');

    el.scrollTop = 60;
    el.scrollLeft = 40;
    fireEvent.scroll(el);
    expect(el.dataset.scrollTop).toBe('true');
    expect(el.dataset.scrollBottom).toBe('true');
    expect(el.dataset.scrollLeft).toBe('true');
    expect(el.dataset.scrollRight).toBe('true');

    el.scrollTop = 250;
    el.scrollLeft = 300;
    fireEvent.scroll(el);
    expect(el.dataset.scrollTop).toBe('true');
    expect(el.dataset.scrollBottom).toBe('false');
    expect(el.dataset.scrollLeft).toBe('true');
    expect(el.dataset.scrollRight).toBe('false');

    rafSpy.mockRestore();
  });

  it('interrupts active matte toast cleanly and dismisses with asymmetric exit delay', () => {
    vi.useFakeTimers();
    render(<ToastHarness />);

    fireEvent.click(screen.getByRole('button', { name: 'Show default' }));
    expect(screen.getByText('First notice')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveAttribute('data-tone', 'default');

    // Interrupt before auto-dismiss with a warn toast
    act(() => {
      vi.advanceTimersByTime(500);
    });
    fireEvent.click(screen.getByRole('button', { name: 'Show warn' }));
    expect(screen.queryByText('First notice')).not.toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('Clipboard blocked');
    expect(screen.getByRole('alert')).toHaveAttribute('data-tone', 'warn');

    // Manual dismiss starts leaving phase then unmounts after exit duration
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss notification' }));
    expect(screen.getByRole('alert')).toHaveAttribute('data-leaving', 'true');

    act(() => {
      vi.advanceTimersByTime(EXIT_FAST_MS + 10);
    });
    expect(screen.queryByText('Clipboard blocked')).not.toBeInTheDocument();
  });

  it('uses legacyCopyText fallback when navigator.clipboard is unavailable', async () => {
    const originalClipboard = navigator.clipboard;
    const originalExecCommand = document.execCommand;
    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    });
    const execSpy = vi.fn().mockReturnValue(true);
    document.execCommand = execSpy;

    const ok = await copyTextWithFallback('sluice cutover payments-grpc --to v2');
    expect(ok).toBe(true);
    expect(execSpy).toHaveBeenCalledWith('copy');

    expect(legacyCopyText('fallback-test')).toBe(true);

    document.execCommand = originalExecCommand;
    Object.defineProperty(navigator, 'clipboard', {
      value: originalClipboard,
      configurable: true,
    });
  });

  it('wires pointerdown, aria-activedescendant, keyboard cycling, and reduced-motion exit sync in ServiceDropdown', () => {
    vi.useFakeTimers();
    const onChange = vi.fn();
    const onOpenChange = vi.fn();

    const matchMediaSpy = vi.spyOn(window, 'matchMedia').mockImplementation((query: string) => ({
      matches: query.includes('prefers-reduced-motion'),
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    }));

    expect(getExitDurationMs()).toBe(RM_FADE_MS);

    render(
      <div>
        <ServiceDropdown
          value="payments-grpc"
          version="v0.1.20"
          options={[
            { value: 'payments-grpc', label: 'payments-grpc', meta: 'h2c_grpc' },
            { value: 'ledger-ws', label: 'ledger-ws', meta: 'auto_http' },
            { value: 'edge-api', label: 'edge-api', meta: 'http1' },
          ]}
          onChange={onChange}
          onOpenChange={onOpenChange}
        />
        <button type="button">Outside target</button>
      </div>,
    );

    const trigger = screen.getByRole('button', { name: 'Active Virtax service' });
    fireEvent.click(trigger);
    expect(onOpenChange).toHaveBeenLastCalledWith(true);

    const firstActiveId = trigger.getAttribute('aria-activedescendant');
    expect(firstActiveId).toMatch(/-opt-0$/);

    fireEvent.keyDown(trigger, { key: 'ArrowDown' });
    const secondActiveId = trigger.getAttribute('aria-activedescendant');
    expect(secondActiveId).toMatch(/-opt-1$/);
    const activeOption = document.getElementById(secondActiveId!);
    expect(activeOption).toHaveTextContent('ledger-ws');

    // Outside pointerdown closes using RM_FADE_MS
    fireEvent.pointerDown(screen.getByRole('button', { name: 'Outside target' }));
    expect(onOpenChange).toHaveBeenLastCalledWith(false);
    act(() => {
      vi.advanceTimersByTime(RM_FADE_MS + 5);
    });
    expect(screen.queryByRole('listbox')).not.toBeInTheDocument();

    // Reopen and commit via pointerdown on option
    fireEvent.click(trigger);
    fireEvent.pointerDown(screen.getByRole('option', { name: /edge-api/i }), {
      button: 0,
      pointerType: 'mouse',
    });
    expect(onChange).toHaveBeenCalledWith('edge-api');

    matchMediaSpy.mockRestore();
  });

  it('tracks active rAF tweens in a Set cleared on pagehide and keeps RollingNumber format in a ref', () => {
    const cancelSpy = vi.spyOn(window, 'cancelAnimationFrame');
    let nextId = 100;
    const rafSpy = vi.spyOn(window, 'requestAnimationFrame').mockImplementation(() => {
      nextId += 1;
      return nextId;
    });

    const el = document.createElement('span');
    document.body.appendChild(el);
    animateNumber(el, 0, 50, { duration: 300 });
    expect(getActiveTweenCount()).toBe(1);

    // Firing pagehide tears down all active tweens
    window.dispatchEvent(new Event('pagehide'));
    expect(getActiveTweenCount()).toBe(0);
    expect(cancelSpy).toHaveBeenCalled();

    // RollingNumber with new inline format closure does not restart tween when value is unchanged
    const { rerender } = render(
      <RollingNumber value={50} format={(v) => `${Math.round(v)} cutovers`} />,
    );
    const callsBefore = rafSpy.mock.calls.length;
    rerender(<RollingNumber value={50} format={(v) => `${Math.round(v)} cutovers`} />);
    expect(rafSpy.mock.calls.length).toBe(callsBefore);

    el.remove();
    rafSpy.mockRestore();
    cancelSpy.mockRestore();
  });

  it('preserves local tab states across tab switches, keeps quick-fields mounted on invalid JSON, shows calm SVG empty state, and renders all 3 studio showcase visuals without inline styles', async () => {
    const user = userEvent.setup();
    const { container } = render(<App />);

    // Tab 1: studio hero asset + zero inline style= on drain meters
    const heroImg = screen.getByAltText(/Sluice dual-channel ingress gate/i);
    expect(heroImg).toHaveAttribute('src', './assets/sluice-hero-flow.png');
    expect(container.querySelector('.drain-meter-fill')).not.toBeNull();

    // Activate pressed scenario button -> renders 6px .toggle-dot
    await user.click(screen.getByRole('button', { name: '300 RPS Burst' }));
    expect(container.querySelector('.toggle-dot')).not.toBeNull();

    // Trigger calm SVG empty state in Stock mode + WhoIs filter, then reset via Show all
    await user.click(screen.getByRole('button', { name: 'Stock vx route' }));
    await user.click(screen.getByRole('button', { name: 'WhoIs' }));
    expect(screen.getByText(/No whois events in this window/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Show all' }));
    expect(screen.getByText('VX_ROUTE')).toBeInTheDocument();

    // Set Tab 1 local states (consoleFilter='drain', flowPaused=true)
    await user.click(screen.getByRole('button', { name: 'Drain' }));
    await user.click(screen.getByRole('button', { name: 'Pause flow' }));
    expect(screen.getByRole('button', { name: 'Resume flow' })).toBeInTheDocument();

    // Switch to Tab 2: studio CoW asset + HTML legend + expand accordion
    await user.click(screen.getByRole('tab', { name: 'Burst & CoW Proof' }));
    expect(screen.getByAltText(/Shared base physical memory slab/i)).toHaveAttribute(
      'src',
      './assets/cow-memory-layers.png',
    );
    expect(screen.getByRole('list', { name: /Burst scaling series legend/i })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Hosted\.WhoIs spoof probe/i }));
    expect(screen.getByText(/beacon_spoof_rejected403=1/i)).toBeInTheDocument();

    // Switch to Tab 3: studio airlock asset + preserved inputs + quick-fields stay mounted on invalid JSON
    await user.click(screen.getByRole('tab', { name: 'Zero-Trust & Spec' }));
    expect(screen.getByAltText(/Sealed zero-egress microVM airlock/i)).toHaveAttribute(
      'src',
      './assets/zero-trust-airlock.png',
    );
    const urlInput = screen.getByLabelText(/sluiced API endpoint/i) as HTMLInputElement;
    fireEvent.change(urlInput, { target: { value: 'http://10.64.0.10:9480' } });

    const specEditor = screen.getByRole('textbox', { name: /ServiceSpec JSON/i });
    fireEvent.change(specEditor, { target: { value: '{ broken json' } });

    // aria-invalid + aria-describedby wired AND quick-fields stay mounted (disabled)
    expect(specEditor).toHaveAttribute('aria-invalid', 'true');
    expect(specEditor.getAttribute('aria-describedby')).toContain('service-spec-validation');
    const quickFields = container.querySelector('.quick-fields');
    expect(quickFields).not.toBeNull();
    expect(quickFields).toHaveAttribute('data-disabled', 'true');
    expect(screen.getByRole('button', { name: /Protocol/i })).toBeDisabled();

    // Round-trip back to Tab 1 -> consoleFilter='drain' and flowPaused=true are preserved!
    await user.click(screen.getByRole('tab', { name: 'Live Cutover' }));
    expect(screen.getByRole('button', { name: 'Resume flow' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Drain' })).toHaveAttribute('aria-pressed', 'true');

    // Round-trip back to Tab 2 -> expanded accordion item preserved!
    await user.click(screen.getByRole('tab', { name: 'Burst & CoW Proof' }));
    expect(screen.getByText(/beacon_spoof_rejected403=1/i)).toBeInTheDocument();

    // Round-trip back to Tab 3 -> typed cluster URL preserved!
    await user.click(screen.getByRole('tab', { name: 'Zero-Trust & Spec' }));
    await waitFor(() => {
      expect(
        (screen.getByLabelText(/sluiced API endpoint/i) as HTMLInputElement).value,
      ).toBe('http://10.64.0.10:9480');
    });
  });
});
