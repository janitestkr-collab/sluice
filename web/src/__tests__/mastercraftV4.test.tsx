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

    // Set Tab 1 local filter state (consoleFilter='drain') and verify honest offline KVM receipt status
    await user.click(screen.getByRole('button', { name: 'Drain' }));
    expect(screen.queryByRole('button', { name: 'Pause flow' })).not.toBeInTheDocument();
    expect(screen.getByText('KVM receipt')).toBeInTheDocument();

    // Switch to Tab 2: studio CoW asset + HTML legend + expand accordion
    await user.click(screen.getByRole('tab', { name: 'Burst & CoW Proof' }));
    expect(screen.getByAltText(/Shared base physical memory slab/i)).toHaveAttribute(
      'src',
      './assets/cow-memory-layers.png',
    );
    expect(screen.getByRole('list', { name: /Burst scaling series legend/i })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Hosted\.WhoIs cross-VM spoof probe/i }));
    expect(screen.getByText(/spoof_error=spoofed_machine_id/i)).toBeInTheDocument();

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

    // Round-trip back to Tab 1 -> consoleFilter='drain' is preserved
    await user.click(screen.getByRole('tab', { name: 'Live Cutover' }));
    expect(screen.getByRole('button', { name: 'Drain' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByText('KVM receipt')).toBeInTheDocument();

    // Round-trip back to Tab 2 -> expanded accordion item preserved!
    await user.click(screen.getByRole('tab', { name: 'Burst & CoW Proof' }));
    expect(screen.getByText(/spoof_error=spoofed_machine_id/i)).toBeInTheDocument();

    // Round-trip back to Tab 3 -> typed cluster URL preserved!
    await user.click(screen.getByRole('tab', { name: 'Zero-Trust & Spec' }));
    await waitFor(() => {
      expect(
        (screen.getByLabelText(/sluiced API endpoint/i) as HTMLInputElement).value,
      ).toBe('http://10.64.0.10:9480');
    });
  });

  it('renders mobile provenance bar across all 3 tabs, exposes accessible .topology-mobile group, makes .reproduce-pre keyboard scrollable, and preserves console row identity after scroll', async () => {
    const user = userEvent.setup();
    const { container } = render(<App />);

    // Mobile provenance bar present above hero on Tab 1
    const mobileBar = container.querySelector('.mobile-provenance-bar');
    expect(mobileBar).not.toBeNull();
    expect(mobileBar).toHaveAttribute('role', 'status');
    expect(mobileBar).toHaveTextContent('Verified KVM · Run #51893274661');
    expect(mobileBar?.querySelector('.status-mark-svg')).not.toBeNull();

    // .topology-mobile lacks aria-hidden and mirrors desktop SVG accessible label
    const desktopSvg = container.querySelector('.topology-diagram');
    const mobileTopology = container.querySelector('.topology-mobile');
    expect(desktopSvg).not.toBeNull();
    expect(mobileTopology).not.toBeNull();
    expect(mobileTopology).not.toHaveAttribute('aria-hidden');
    expect(mobileTopology).toHaveAttribute('role', 'group');
    expect(mobileTopology?.getAttribute('aria-label')).toBe(desktopSvg?.getAttribute('aria-label'));

    // Filter swap + subsequent scroll keeps existing <li> DOM nodes mounted (unconditional key)
    await user.click(screen.getByRole('button', { name: 'Drain' }));
    const consoleLog = screen.getByRole('log', { name: /Sluice data-plane receipt events/i });
    const firstRowBeforeScroll = consoleLog.querySelector('li.console-entry');
    expect(firstRowBeforeScroll).not.toBeNull();
    fireEvent.scroll(consoleLog);
    const firstRowAfterScroll = consoleLog.querySelector('li.console-entry');
    expect(firstRowAfterScroll).toBe(firstRowBeforeScroll);

    // Tab 2: mobile provenance stays rendered + .reproduce-pre is keyboard-focusable region
    await user.click(screen.getByRole('tab', { name: 'Burst & CoW Proof' }));
    expect(container.querySelector('.mobile-provenance-bar')).toHaveTextContent(
      'Verified KVM · Run #51893274661',
    );
    const reproducePre = screen.getByRole('region', { name: 'Reproducible CLI commands' });
    expect(reproducePre.tagName).toBe('PRE');
    expect(reproducePre).toHaveAttribute('tabindex', '0');

    // Tab 3: mobile provenance stays rendered
    await user.click(screen.getByRole('tab', { name: 'Zero-Trust & Spec' }));
    expect(container.querySelector('.mobile-provenance-bar')).toHaveTextContent(
      'Verified KVM · Run #51893274661',
    );
  });

  it('renders interactive Pause/Resume flow toggle only when connected to live sluiced SSE and preserves pause state across tabs', async () => {
    const user = userEvent.setup();
    const closeSpy = vi.fn();

    class MockEventSource {
      onmessage: ((ev: MessageEvent) => void) | null = null;
      onerror: (() => void) | null = null;
      constructor(public readonly url: string) {}
      close = closeSpy;
    }

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ virtax_version: '0.1.20', services: ['payments-grpc'] }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    const originalEventSource = globalThis.EventSource;
    Object.defineProperty(globalThis, 'EventSource', {
      value: MockEventSource,
      configurable: true,
      writable: true,
    });

    try {
      const { container } = render(<App />);

      // Disconnected: no Pause button
      expect(screen.queryByRole('button', { name: 'Pause flow' })).not.toBeInTheDocument();
      expect(screen.getByText('KVM receipt')).toBeInTheDocument();

      // Connect live cluster in Tab 3
      await user.click(screen.getByRole('tab', { name: 'Zero-Trust & Spec' }));
      await user.click(screen.getByRole('button', { name: 'Connect REST + SSE' }));

      await waitFor(() => {
        expect(container.querySelector('.mobile-provenance-bar')).toHaveTextContent(
          'Live sluiced stream',
        );
      });

      // Return to Tab 1: liveStreamActive is true -> interactive Pause flow renders and toggles
      await user.click(screen.getByRole('tab', { name: 'Live Cutover' }));
      expect(screen.queryByText('KVM receipt')).not.toBeInTheDocument();
      const pauseBtn = screen.getByRole('button', { name: 'Pause flow' });
      await user.click(pauseBtn);
      expect(screen.getByRole('button', { name: 'Resume flow' })).toBeInTheDocument();

      // Tab round-trip preserves flowPaused=true while stream stays live
      await user.click(screen.getByRole('tab', { name: 'Burst & CoW Proof' }));
      await user.click(screen.getByRole('tab', { name: 'Live Cutover' }));
      expect(screen.getByRole('button', { name: 'Resume flow' })).toBeInTheDocument();

      // Pausing the SSE stream switches topology bar to calm Stream paused status
      await user.click(screen.getByRole('button', { name: 'Pause' }));
      expect(screen.queryByRole('button', { name: 'Resume flow' })).not.toBeInTheDocument();
      expect(screen.getByText('Stream paused')).toBeInTheDocument();
    } finally {
      fetchSpy.mockRestore();
      Object.defineProperty(globalThis, 'EventSource', {
        value: originalEventSource,
        configurable: true,
        writable: true,
      });
    }
  });
});
