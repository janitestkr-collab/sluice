import { useCallback, useEffect, useRef, useState } from 'react';
import { getExitDurationMs } from '../lib/motion';
import { CloseIcon, StatusMark } from './Icons';

export type ToastTone = 'default' | 'success' | 'warn';

export interface ToastItem {
  id: number;
  tone: ToastTone;
  message: string;
}

const DEFAULT_TOAST_DURATION_MS = 3200;

interface AriaNotifyDocument extends Document {
  ariaNotify?: (announcement: string, options?: { priority?: 'normal' | 'high' }) => void;
}

/**
 * Interruptible matte toast controller with asymmetric 240ms enter / 130ms exit
 * (110ms reduced-motion fade) and pause-on-hover/focus auto-dismissal.
 */
export function useToastController() {
  const [toast, setToast] = useState<ToastItem | null>(null);
  const [leaving, setLeaving] = useState(false);
  const seqRef = useRef(0);
  const dismissTimerRef = useRef<number | null>(null);
  const exitTimerRef = useRef<number | null>(null);
  const pausedRef = useRef(false);

  const clearTimers = useCallback(() => {
    if (dismissTimerRef.current !== null) {
      window.clearTimeout(dismissTimerRef.current);
      dismissTimerRef.current = null;
    }
    if (exitTimerRef.current !== null) {
      window.clearTimeout(exitTimerRef.current);
      exitTimerRef.current = null;
    }
  }, []);

  const dismiss = useCallback(() => {
    clearTimers();
    setLeaving(true);
    const delay = getExitDurationMs();
    exitTimerRef.current = window.setTimeout(() => {
      exitTimerRef.current = null;
      setToast(null);
      setLeaving(false);
    }, delay);
  }, [clearTimers]);

  const scheduleAutoDismiss = useCallback(
    (durationMs = DEFAULT_TOAST_DURATION_MS) => {
      if (dismissTimerRef.current !== null) {
        window.clearTimeout(dismissTimerRef.current);
      }
      dismissTimerRef.current = window.setTimeout(() => {
        dismissTimerRef.current = null;
        if (!pausedRef.current) {
          dismiss();
        }
      }, durationMs);
    },
    [dismiss],
  );

  const showToast = useCallback(
    (tone: ToastTone, message: string, durationMs = DEFAULT_TOAST_DURATION_MS) => {
      clearTimers();
      pausedRef.current = false;
      seqRef.current += 1;
      setLeaving(false);
      setToast({ id: seqRef.current, tone, message });

      const doc = typeof document !== 'undefined' ? (document as AriaNotifyDocument) : null;
      if (doc && typeof doc.ariaNotify === 'function') {
        try {
          doc.ariaNotify(message, { priority: tone === 'warn' ? 'high' : 'normal' });
        } catch {
          // Live region remains active as accessible fallback.
        }
      }

      scheduleAutoDismiss(durationMs);
    },
    [clearTimers, scheduleAutoDismiss],
  );

  const pauseAutoDismiss = useCallback(() => {
    pausedRef.current = true;
    if (dismissTimerRef.current !== null) {
      window.clearTimeout(dismissTimerRef.current);
      dismissTimerRef.current = null;
    }
  }, []);

  const resumeAutoDismiss = useCallback(() => {
    pausedRef.current = false;
    if (toast && !leaving) {
      scheduleAutoDismiss(1800);
    }
  }, [toast, leaving, scheduleAutoDismiss]);

  useEffect(() => {
    return clearTimers;
  }, [clearTimers]);

  return {
    toast,
    leaving,
    showToast,
    dismiss,
    pauseAutoDismiss,
    resumeAutoDismiss,
  };
}

interface ToastViewportProps {
  toast: ToastItem | null;
  leaving: boolean;
  onDismiss: () => void;
  onPause: () => void;
  onResume: () => void;
}

export function ToastViewport({
  toast,
  leaving,
  onDismiss,
  onPause,
  onResume,
}: ToastViewportProps) {
  const markTone =
    toast?.tone === 'success' ? 'primary' : toast?.tone === 'warn' ? 'amber' : 'muted';

  return (
    <div className="toast-region" role="region" aria-label="Notifications">
      {toast ? (
        <div
          key={toast.id}
          className="toast-card"
          role={toast.tone === 'warn' ? 'alert' : 'status'}
          aria-live={toast.tone === 'warn' ? 'assertive' : 'polite'}
          aria-atomic="true"
          data-tone={toast.tone}
          data-leaving={leaving ? 'true' : undefined}
          onMouseEnter={onPause}
          onMouseLeave={onResume}
          onFocus={onPause}
          onBlur={onResume}
        >
          <StatusMark tone={markTone} />
          <span className="toast-message">{toast.message}</span>
          <button
            type="button"
            className="toast-close btn-press-sm"
            onClick={onDismiss}
            aria-label="Dismiss notification"
          >
            <CloseIcon />
          </button>
        </div>
      ) : null}
    </div>
  );
}
