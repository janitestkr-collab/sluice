import { useCallback, useEffect, useState, type RefObject } from 'react';

export interface ScrollEdgeState {
  top: boolean;
  bottom: boolean;
  left: boolean;
  right: boolean;
  atBottom: boolean;
}

const DEFAULT_EDGE_STATE: ScrollEdgeState = {
  top: false,
  bottom: false,
  left: false,
  right: false,
  atBottom: true,
};

const EDGE_THRESHOLD_PX = 4;

/**
 * Tracks scroll overflow edges using passive scroll listeners coalesced via rAF
 * plus ResizeObserver. Writes data-scroll-top/bottom/left/right onto the target
 * element to drive 4-state CSS mask-image fades without layout thrashing.
 */
export function useScrollEdges(
  ref: RefObject<HTMLElement | null>,
  depKey?: string | number,
): ScrollEdgeState {
  const [edges, setEdges] = useState<ScrollEdgeState>(DEFAULT_EDGE_STATE);

  const measure = useCallback(() => {
    const el = ref.current;
    if (!el) return;

    const top = el.scrollTop > EDGE_THRESHOLD_PX;
    const bottom = el.scrollTop + el.clientHeight < el.scrollHeight - EDGE_THRESHOLD_PX;
    const left = el.scrollLeft > EDGE_THRESHOLD_PX;
    const right = el.scrollLeft + el.clientWidth < el.scrollWidth - EDGE_THRESHOLD_PX;
    const atBottom = !bottom;

    el.dataset.scrollTop = top ? 'true' : 'false';
    el.dataset.scrollBottom = bottom ? 'true' : 'false';
    el.dataset.scrollLeft = left ? 'true' : 'false';
    el.dataset.scrollRight = right ? 'true' : 'false';

    setEdges((prev) => {
      if (
        prev.top === top &&
        prev.bottom === bottom &&
        prev.left === left &&
        prev.right === right &&
        prev.atBottom === atBottom
      ) {
        return prev;
      }
      return { top, bottom, left, right, atBottom };
    });
  }, [ref]);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;

    let rafId: number | null = null;
    let pending = false;

    const scheduleMeasure = () => {
      if (pending) return;
      pending = true;
      if (typeof window !== 'undefined' && typeof window.requestAnimationFrame === 'function') {
        rafId = window.requestAnimationFrame(() => {
          pending = false;
          rafId = null;
          measure();
        });
      } else {
        pending = false;
        measure();
      }
    };

    measure();

    el.addEventListener('scroll', scheduleMeasure, { passive: true });
    window.addEventListener('resize', scheduleMeasure, { passive: true });

    let resizeObserver: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      resizeObserver = new ResizeObserver(scheduleMeasure);
      resizeObserver.observe(el);
    }

    return () => {
      el.removeEventListener('scroll', scheduleMeasure);
      window.removeEventListener('resize', scheduleMeasure);
      resizeObserver?.disconnect();
      if (rafId !== null && typeof window !== 'undefined') {
        window.cancelAnimationFrame(rafId);
      }
    };
  }, [ref, measure, depKey]);

  return edges;
}
