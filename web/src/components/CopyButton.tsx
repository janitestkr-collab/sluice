import { useEffect, useRef, useState } from 'react';
import { CheckIcon, CopyIcon } from './Icons';

interface CopyButtonProps {
  text: string;
  label: string;
  variant?: 'console' | 'secondary';
}

export function CopyButton({ text, label, variant = 'console' }: CopyButtonProps) {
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
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
      }
      setCopied(true);
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      timerRef.current = window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  return (
    <button
      type="button"
      className={
        variant === 'console'
          ? `btn-console btn-press-sm${copied ? ' is-copied' : ''}`
          : `btn-secondary btn-press-sm${copied ? ' is-copied' : ''}`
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
