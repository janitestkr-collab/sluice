import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from 'react';

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

export interface AnimateNumberOptions {
  duration?: number;
  decimals?: number;
  format?: (value: number) => string;
}

const activeTweens = new WeakMap<
  HTMLElement,
  { rafId: number; current: number; finalText: string }
>();

/**
 * 60fps cubic ease-out rolling counter with tabular-nums stability and instant reduced-motion snap.
 */
export function animateNumber(
  el: HTMLElement | null,
  from: number,
  to: number,
  options: AnimateNumberOptions = {},
): () => void {
  if (!el) return () => {};
  const { duration = 360, decimals = 0, format } = options;

  const prev = activeTweens.get(el);
  if (prev && prev.rafId) {
    window.cancelAnimationFrame(prev.rafId);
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
    activeTweens.delete(el);
    return () => {};
  }

  const startTime = performance.now();
  const state = { rafId: 0, current: startVal, finalText };
  activeTweens.set(el, state);

  const easeOutCubic = (t: number) => 1 - Math.pow(1 - t, 3);

  const tick = (now: number) => {
    if (!el.isConnected) {
      activeTweens.delete(el);
      return;
    }
    const progress = Math.min(1, Math.max(0, (now - startTime) / duration));
    const current = progress >= 1 ? endVal : startVal + delta * easeOutCubic(progress);
    state.current = current;
    el.textContent = progress >= 1 ? finalText : formatVal(current);
    if (progress < 1) {
      state.rafId = window.requestAnimationFrame(tick);
    } else {
      activeTweens.delete(el);
    }
  };

  el.textContent = formatVal(startVal);
  state.rafId = window.requestAnimationFrame(tick);

  return () => {
    if (state.rafId) {
      window.cancelAnimationFrame(state.rafId);
    }
    if (activeTweens.get(el) === state) {
      activeTweens.delete(el);
    }
  };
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

  const formatVal =
    format ??
    ((val: number) =>
      decimals > 0 ? val.toFixed(decimals) : Math.round(val).toLocaleString());

  useEffect(() => {
    const prev = prevRef.current;
    prevRef.current = value;
    if (prev === value) return;
    return animateNumber(spanRef.current, prev, value, { duration, decimals, format: formatVal });
  }, [value, duration, decimals, formatVal]);

  return (
    <span ref={spanRef} className={className ? `tabular ${className}` : 'tabular'}>
      {formatVal(value)}
    </span>
  );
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
