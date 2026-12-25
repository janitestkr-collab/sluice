import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { getExitDurationMs } from '../lib/motion';
import { CheckIcon, ChevronDownIcon, ServiceNodeIcon } from './Icons';

export interface DropdownOption {
  value: string;
  label: string;
  meta?: string;
}

interface ServiceDropdownProps {
  value: string;
  version: string;
  options: DropdownOption[];
  onChange: (value: string) => void;
  onOpenChange?: (open: boolean) => void;
  ariaLabel?: string;
}

/**
 * Custom matte service selector replacing native OS <select> with accessible ARIA listbox,
 * pointerdown dismissal/selection, aria-activedescendant, viewport clamp, and reduced-motion exit sync.
 */
export function ServiceDropdown({
  value,
  version,
  options,
  onChange,
  onOpenChange,
  ariaLabel = 'Active Virtax service',
}: ServiceDropdownProps) {
  const [open, setOpen] = useState(false);
  const [closing, setClosing] = useState(false);
  const [highlightedIndex, setHighlightedIndex] = useState(0);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const optionRefs = useRef<(HTMLLIElement | null)[]>([]);
  const closeTimerRef = useRef<number | null>(null);
  const onOpenChangeRef = useRef(onOpenChange);
  onOpenChangeRef.current = onOpenChange;
  const listboxId = useId();

  const selectedIndex = Math.max(
    0,
    options.findIndex((opt) => opt.value === value),
  );
  const selectedOption = options[selectedIndex] ?? options[0];

  const closeMenu = useCallback(
    (restoreFocus = false) => {
      if (!open && !closing) return;
      setClosing(true);
      onOpenChangeRef.current?.(false);
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
      }
      const exitMs = getExitDurationMs();
      closeTimerRef.current = window.setTimeout(() => {
        closeTimerRef.current = null;
        setOpen(false);
        setClosing(false);
      }, exitMs);
      if (restoreFocus) {
        triggerRef.current?.focus();
      }
    },
    [open, closing],
  );

  const openMenu = useCallback(() => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    setClosing(false);
    setHighlightedIndex(selectedIndex);
    setOpen(true);
    onOpenChangeRef.current?.(true);
  }, [selectedIndex]);

  useEffect(() => {
    return () => {
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
      }
      onOpenChangeRef.current?.(false);
    };
  }, []);

  useEffect(() => {
    if (!open) return;

    function handlePointerDown(e: PointerEvent) {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        closeMenu(false);
      }
    }

    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        e.preventDefault();
        closeMenu(true);
      }
    }

    document.addEventListener('pointerdown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open, closeMenu]);

  useEffect(() => {
    if (!open || closing) return;
    const activeOpt = optionRefs.current[highlightedIndex];
    activeOpt?.scrollIntoView?.({ block: 'nearest' });
  }, [open, closing, highlightedIndex]);

  function commitSelection(index: number) {
    const chosen = options[index];
    if (chosen) {
      onChange(chosen.value);
    }
    closeMenu(true);
  }

  function handleTriggerKeyDown(e: React.KeyboardEvent<HTMLButtonElement>) {
    if (!open || closing) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openMenu();
      }
      return;
    }

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setHighlightedIndex((i) => (i + 1) % options.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setHighlightedIndex((i) => (i - 1 + options.length) % options.length);
    } else if (e.key === 'Home') {
      e.preventDefault();
      setHighlightedIndex(0);
    } else if (e.key === 'End') {
      e.preventDefault();
      setHighlightedIndex(options.length - 1);
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      commitSelection(highlightedIndex);
    } else if (e.key === 'Tab') {
      closeMenu(false);
    }
  }

  const activeOptionId = open && !closing ? `${listboxId}-opt-${highlightedIndex}` : undefined;

  return (
    <div className="matte-dropdown" ref={rootRef} data-open={open && !closing ? 'true' : 'false'}>
      <button
        ref={triggerRef}
        type="button"
        className="service-dropdown-trigger btn-press-md"
        aria-label={ariaLabel}
        aria-haspopup="listbox"
        aria-expanded={open && !closing}
        aria-controls={listboxId}
        aria-activedescendant={activeOptionId}
        onClick={() => (open && !closing ? closeMenu(false) : openMenu())}
        onKeyDown={handleTriggerKeyDown}
      >
        <span className="service-trigger-leading">
          <ServiceNodeIcon />
          <span className="service-trigger-name">{selectedOption?.label}</span>
          <span className="service-trigger-ver mono tabular">{version}</span>
        </span>
        <ChevronDownIcon />
      </button>

      {open ? (
        <ul
          id={listboxId}
          role="listbox"
          className="matte-dropdown-menu"
          data-leaving={closing ? 'true' : undefined}
          aria-label={ariaLabel}
        >
          {options.map((opt, idx) => {
            const isSelected = opt.value === value;
            const isHighlighted = idx === highlightedIndex;
            const optId = `${listboxId}-opt-${idx}`;
            return (
              <li
                key={opt.value}
                id={optId}
                ref={(el) => {
                  optionRefs.current[idx] = el;
                }}
                role="option"
                aria-selected={isSelected}
                className={`matte-dropdown-option btn-press-md${isHighlighted ? ' is-highlighted' : ''}`}
                onPointerMove={() => setHighlightedIndex(idx)}
                onPointerDown={(e) => {
                  if (e.pointerType === 'mouse' && e.button !== 0) return;
                  e.preventDefault();
                  commitSelection(idx);
                }}
              >
                <span className="dropdown-option-copy">
                  <span className="dropdown-option-label mono">{opt.label}</span>
                  {opt.meta ? <span className="dropdown-option-meta">{opt.meta}</span> : null}
                </span>
                <span className="dropdown-option-check" aria-hidden="true">
                  {isSelected ? <CheckIcon draw /> : null}
                </span>
              </li>
            );
          })}
        </ul>
      ) : null}
    </div>
  );
}

interface MatteSelectProps {
  id: string;
  labelId: string;
  value: string;
  options: DropdownOption[];
  disabled?: boolean;
  onChange: (value: string) => void;
  onOpenChange?: (open: boolean) => void;
}

/**
 * Custom matte form field selector matching ServiceDropdown tactile craft for Zero-Trust & Spec.
 */
export function MatteSelect({
  id,
  labelId,
  value,
  options,
  disabled = false,
  onChange,
  onOpenChange,
}: MatteSelectProps) {
  const [open, setOpen] = useState(false);
  const [closing, setClosing] = useState(false);
  const [highlightedIndex, setHighlightedIndex] = useState(0);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const optionRefs = useRef<(HTMLLIElement | null)[]>([]);
  const closeTimerRef = useRef<number | null>(null);
  const onOpenChangeRef = useRef(onOpenChange);
  onOpenChangeRef.current = onOpenChange;
  const listboxId = `${id}-listbox`;

  const selectedIndex = Math.max(
    0,
    options.findIndex((opt) => opt.value === value),
  );
  const selectedOption = options[selectedIndex] ?? options[0];

  const closeMenu = useCallback(
    (restoreFocus = false) => {
      if (!open && !closing) return;
      setClosing(true);
      onOpenChangeRef.current?.(false);
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
      }
      const exitMs = getExitDurationMs();
      closeTimerRef.current = window.setTimeout(() => {
        closeTimerRef.current = null;
        setOpen(false);
        setClosing(false);
      }, exitMs);
      if (restoreFocus) {
        triggerRef.current?.focus();
      }
    },
    [open, closing],
  );

  const openMenu = useCallback(() => {
    if (disabled) return;
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    setClosing(false);
    setHighlightedIndex(selectedIndex);
    setOpen(true);
    onOpenChangeRef.current?.(true);
  }, [disabled, selectedIndex]);

  useEffect(() => {
    if (disabled && open) {
      closeMenu(false);
    }
  }, [disabled, open, closeMenu]);

  useEffect(() => {
    return () => {
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
      }
      onOpenChangeRef.current?.(false);
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    function handleOutside(e: PointerEvent) {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        closeMenu(false);
      }
    }
    function handleEsc(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        e.preventDefault();
        closeMenu(true);
      }
    }
    document.addEventListener('pointerdown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('pointerdown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
    };
  }, [open, closeMenu]);

  useEffect(() => {
    if (!open || closing) return;
    const activeOpt = optionRefs.current[highlightedIndex];
    activeOpt?.scrollIntoView?.({ block: 'nearest' });
  }, [open, closing, highlightedIndex]);

  function commitSelection(index: number) {
    const chosen = options[index];
    if (chosen) {
      onChange(chosen.value);
    }
    closeMenu(true);
  }

  function handleKeyDown(e: React.KeyboardEvent<HTMLButtonElement>) {
    if (disabled) return;
    if (!open || closing) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openMenu();
      }
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setHighlightedIndex((i) => (i + 1) % options.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setHighlightedIndex((i) => (i - 1 + options.length) % options.length);
    } else if (e.key === 'Home') {
      e.preventDefault();
      setHighlightedIndex(0);
    } else if (e.key === 'End') {
      e.preventDefault();
      setHighlightedIndex(options.length - 1);
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      commitSelection(highlightedIndex);
    } else if (e.key === 'Tab') {
      closeMenu(false);
    }
  }

  const activeOptionId = open && !closing ? `${listboxId}-opt-${highlightedIndex}` : undefined;

  return (
    <div
      className="matte-dropdown matte-select-field"
      ref={rootRef}
      data-open={open && !closing ? 'true' : 'false'}
      data-disabled={disabled ? 'true' : undefined}
    >
      <button
        ref={triggerRef}
        id={id}
        type="button"
        disabled={disabled}
        className="matte-select-trigger btn-press-md"
        aria-labelledby={`${labelId} ${id}`}
        aria-haspopup="listbox"
        aria-expanded={open && !closing}
        aria-controls={listboxId}
        aria-activedescendant={activeOptionId}
        onClick={() => (open && !closing ? closeMenu(false) : openMenu())}
        onKeyDown={handleKeyDown}
      >
        <span className="mono">{selectedOption?.label}</span>
        <ChevronDownIcon />
      </button>

      {open ? (
        <ul
          id={listboxId}
          role="listbox"
          className="matte-dropdown-menu"
          data-leaving={closing ? 'true' : undefined}
          aria-labelledby={labelId}
        >
          {options.map((opt, idx) => {
            const isSelected = opt.value === value;
            const optId = `${listboxId}-opt-${idx}`;
            return (
              <li
                key={opt.value}
                id={optId}
                ref={(el) => {
                  optionRefs.current[idx] = el;
                }}
                role="option"
                aria-selected={isSelected}
                className={`matte-dropdown-option btn-press-md${idx === highlightedIndex ? ' is-highlighted' : ''}`}
                onPointerMove={() => setHighlightedIndex(idx)}
                onPointerDown={(e) => {
                  if (e.pointerType === 'mouse' && e.button !== 0) return;
                  e.preventDefault();
                  commitSelection(idx);
                }}
              >
                <span className="dropdown-option-label mono">{opt.label}</span>
                <span className="dropdown-option-check" aria-hidden="true">
                  {isSelected ? <CheckIcon draw /> : null}
                </span>
              </li>
            );
          })}
        </ul>
      ) : null}
    </div>
  );
}
