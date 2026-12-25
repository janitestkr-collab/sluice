import { useEffect, useRef, useState } from 'react';
import { copyTextWithFallback } from '../lib/clipboard';
import { CheckIcon, CopyIcon } from './Icons';
import type { ToastTone } from './Toast';

interface CopyButtonProps {
  text: string;
  label: string;
  variant?: 'console' | 'secondary';
  copiedMessage?: string;
  onNotify?: (tone: ToastTone, message: string) => void;
}

export function CopyButton({
  text,
  label,
  variant = 'console',
  copiedMessage,
  onNotify,
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  async function handleCopy() {
    const ok = await copyTextWithFallback(text);
    if (ok) {
      setCopied(true);
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        setCopied(false);
      }, 1800);
      onNotify?.('success', copiedMessage ?? `Copied: ${label}`);
    } else {
      setCopied(false);
      onNotify?.('warn', 'Clipboard unavailable in this browser context.');
    }
  }

  return (
    <button
      type="button"
      className={
        variant === 'console'
          ? `btn-console btn-press-sm${copied ? ' is-copied' : ''}`
          : `btn-secondary btn-press-md${copied ? ' is-copied' : ''}`
      }
      onClick={handleCopy}
      aria-label={copied ? `Copied: ${label}` : label}
      data-copied={copied ? 'true' : undefined}
    >
      {copied ? <CheckIcon draw /> : <CopyIcon />}
      <span>{copied ? 'Copied' : 'Copy'}</span>
    </button>
  );
}
