import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from 'react';

export const EXIT_FAST_MS = 130;
export const RM_FADE_MS = 110;

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

export function getExitDurationMs(): number {
  return prefersReducedMotion() ? RM_FADE_MS : EXIT_FAST_MS;
}

export interface AnimateNumberOptions {
  duration?: number;
  decimals?: number;
  format?: (value: number) => string;
}

interface ActiveTweenHandle {
  el: HTMLElement;
  rafId: number;
  current: number;
  finalText: string;
  cancel: () => void;
}

const activeTweensByEl = new WeakMap<HTMLElement, ActiveTweenHandle>();
const activeTweenHub = new Set<ActiveTweenHandle>();

/**
 * Cancels every active rAF number tween and clears the lifecycle hub.
 * Bound automatically to window `pagehide` for zero-leak teardown.
 */
export function cancelAllMotionTweens(): void {
  const handles = Array.from(activeTweenHub);
  for (const handle of handles) {
    handle.cancel();
  }
  activeTweenHub.clear();
}

export function getActiveTweenCount(): number {
  return activeTweenHub.size;
}

if (typeof window !== 'undefined') {
  window.addEventListener('pagehide', cancelAllMotionTweens);
}

/**
 * 60fps cubic ease-out rolling counter with tabular-nums stability, instant reduced-motion snap,
 * and centralized Set-tracked rAF teardown on unmount and pagehide.
 */
export function animateNumber(
  el: HTMLElement | null,
  from: number,
  to: number,
  options: AnimateNumberOptions = {},
): () => void {
  if (!el) return () => {};
  const { duration = 360, decimals = 0, format } = options;

  const prev = activeTweensByEl.get(el);
  if (prev) {
    prev.cancel();
  }

  const endVal = Number.isFinite(to) ? to : 0;
  const startVal = Number.isFinite(from) ? from : endVal;
  const delta = endVal - startVal;
  const formatVal =
    format ??
    ((val: number) =>
      decimals > 0 ? val.toFixed(decimals) : Math.round(val).toLocaleString());
  const finalText = formatVal(endVal);

  // Instant commit on reduced motion or tiny step delta (e.g. 50 -> 51) for crisp responsiveness
  const minStep = decimals > 0 ? 0.15 : 2;
  if (
    prefersReducedMotion() ||
    Math.abs(delta) < minStep ||
    duration <= 0 ||
    typeof window === 'undefined' ||
    typeof window.requestAnimationFrame !== 'function'
  ) {
    el.textContent = finalText;
    activeTweensByEl.delete(el);
    return () => {};
  }

  const startTime = performance.now();
  const handle: ActiveTweenHandle = {
    el,
    rafId: 0,
    current: startVal,
    finalText,
    cancel: () => {
      if (handle.rafId) {
        window.cancelAnimationFrame(handle.rafId);
        handle.rafId = 0;
      }
      activeTweenHub.delete(handle);
      if (activeTweensByEl.get(el) === handle) {
        activeTweensByEl.delete(el);
      }
    },
  };

  activeTweensByEl.set(el, handle);
  activeTweenHub.add(handle);

  const easeOutCubic = (t: number) => 1 - Math.pow(1 - t, 3);

  const tick = (now: number) => {
    if (!el.isConnected) {
      handle.cancel();
      return;
    }
    const progress = Math.min(1, Math.max(0, (now - startTime) / duration));
    const current = progress >= 1 ? endVal : startVal + delta * easeOutCubic(progress);
    handle.current = current;
    el.textContent = progress >= 1 ? finalText : formatVal(current);
    if (progress < 1) {
      handle.rafId = window.requestAnimationFrame(tick);
    } else {
      handle.rafId = 0;
      activeTweenHub.delete(handle);
      if (activeTweensByEl.get(el) === handle) {
        activeTweensByEl.delete(el);
      }
    }
  };

  el.textContent = formatVal(startVal);
  handle.rafId = window.requestAnimationFrame(tick);

  return handle.cancel;
}

interface RollingNumberProps {
  value: number;
  decimals?: number;
  duration?: number;
  format?: (val: number) => string;
  className?: string;
}

/**
 * Renders an exact initial value synchronously and smoothly rolls via rAF on multi-unit changes.
 * Keeps `format` in a ref so inline formatter closures never interrupt active tweens.
 */
export function RollingNumber({
  value,
  decimals = 0,
  duration = 360,
  format,
  className,
}: RollingNumberProps) {
  const spanRef = useRef<HTMLSpanElement | null>(null);
  const prevRef = useRef<number>(value);
  const formatRef = useRef(format);
  formatRef.current = format;

  const formatCurrent = (val: number) =>
    formatRef.current
      ? formatRef.current(val)
      : decimals > 0
        ? val.toFixed(decimals)
        : Math.round(val).toLocaleString();

  useEffect(() => {
    const prev = prevRef.current;
    prevRef.current = value;
    if (prev === value) return;
    return animateNumber(spanRef.current, prev, value, {
      duration,
      decimals,
      format: (v) =>
        formatRef.current
          ? formatRef.current(v)
          : decimals > 0
            ? v.toFixed(decimals)
            : Math.round(v).toLocaleString(),
    });
  }, [value, duration, decimals]);

  return (
    <span ref={spanRef} className={className ? `tabular ${className}` : 'tabular'}>
      {formatCurrent(value)}
    </span>
  );
}

/**
 * Returns a ref callback that sets CSS custom property `--ratio` without inline JSX `style=`.
 */
export function setRatioVar(ratio: number) {
  const clamped = Number.isFinite(ratio) ? Math.max(0, Math.min(1, ratio)) : 0;
  return (el: HTMLElement | null) => {
    if (el) {
      el.style.setProperty('--ratio', String(clamped));
    }
  };
}

/**
 * Tracks document.hidden via visibilitychange so ambient animations pause in background tabs.
 */
export function useDocumentHidden(): boolean {
  const [hidden, setHidden] = useState<boolean>(() =>
    typeof document !== 'undefined' ? Boolean(document.hidden) : false,
  );

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const onVisibilityChange = () => setHidden(Boolean(document.hidden));
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, []);

  return hidden;
}

/**
 * Measures active tab/segment button geometry and drives a GPU ::before sliding capsule
 * via CSS translate3d (--pill-x) and instant width token (--pill-w) with zero width transition.
 */
export function useSlidingCapsule(
  containerRef: RefObject<HTMLElement | null>,
  activeKey: string,
) {
  const prevGeomRef = useRef<{ x: number; w: number } | null>(null);
  const elasticTimerRef = useRef<number | null>(null);
  const rafRef = useRef<number | null>(null);
  const [ready, setReady] = useState(false);

  const syncCapsule = useRef((animate: boolean) => {
    const track = containerRef.current;
    if (!track) return;
    const activeEl = track.querySelector<HTMLElement>(
      '[aria-selected="true"], [aria-pressed="true"]',
    );
    if (!activeEl) return;

    const x = activeEl.offsetLeft;
    const w = activeEl.offsetWidth;
    if (w <= 0) return;

    const prev = prevGeomRef.current;
    const movedX = Boolean(prev && Math.abs(prev.x - x) > 0.5);
    const shouldAnimate = Boolean(animate && prev && movedX && !prefersReducedMotion());
    prevGeomRef.current = { x, w };

    if (elasticTimerRef.current !== null) {
      window.clearTimeout(elasticTimerRef.current);
      elasticTimerRef.current = null;
    }
    if (rafRef.current !== null) {
      window.cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }

    if (!shouldAnimate) {
      track.dataset.pillSnap = 'true';
      delete track.dataset.pillElastic;
      track.style.setProperty('--pill-x', `${x}px`);
      track.style.setProperty('--pill-w', `${w}px`);
      track.dataset.pillReady = 'true';
      setReady(true);
      rafRef.current = window.requestAnimationFrame(() => {
        rafRef.current = null;
        if (track.isConnected) {
          delete track.dataset.pillSnap;
        }
      });
      return;
    }

    delete track.dataset.pillSnap;
    delete track.dataset.pillElastic;
    track.style.setProperty('--pill-x', `${x}px`);
    track.style.setProperty('--pill-w', `${w}px`);
    track.dataset.pillReady = 'true';
    setReady(true);

    rafRef.current = window.requestAnimationFrame(() => {
      rafRef.current = null;
      if (!track.isConnected) return;
      track.dataset.pillElastic = 'true';
      elasticTimerRef.current = window.setTimeout(() => {
        elasticTimerRef.current = null;
        if (track.isConnected) {
          delete track.dataset.pillElastic;
        }
      }, 170);
    });
  });

  useLayoutEffect(() => {
    syncCapsule.current(true);
  }, [activeKey]);

  useEffect(() => {
    const track = containerRef.current;
    if (!track) return;

    const onResize = () => syncCapsule.current(false);
    window.addEventListener('resize', onResize, { passive: true });

    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      observer = new ResizeObserver(() => syncCapsule.current(false));
      observer.observe(track);
    }

    return () => {
      window.removeEventListener('resize', onResize);
      observer?.disconnect();
      if (elasticTimerRef.current !== null) {
        window.clearTimeout(elasticTimerRef.current);
      }
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
      }
    };
  }, [containerRef]);

  return ready;
}
