import { useEffect, useId, useRef, useState } from 'react';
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
  ariaLabel?: string;
}

/**
 * Custom matte service selector replacing native OS <select> with accessible ARIA listbox,
 * external matte elevation, and animated checkmark stroke-draw.
 */
export function ServiceDropdown({
  value,
  version,
  options,
  onChange,
  ariaLabel = 'Active Virtax service',
}: ServiceDropdownProps) {
  const [open, setOpen] = useState(false);
  const [closing, setClosing] = useState(false);
  const [highlightedIndex, setHighlightedIndex] = useState(0);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const closeTimerRef = useRef<number | null>(null);
  const listboxId = useId();

  const selectedIndex = Math.max(
    0,
    options.findIndex((opt) => opt.value === value),
  );
  const selectedOption = options[selectedIndex] ?? options[0];

  const closeMenu = (restoreFocus = false) => {
    if (!open && !closing) return;
    setClosing(true);
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
    }
    closeTimerRef.current = window.setTimeout(() => {
      closeTimerRef.current = null;
      setOpen(false);
      setClosing(false);
    }, 130);
    if (restoreFocus) {
      triggerRef.current?.focus();
    }
  };

  const openMenu = () => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    setClosing(false);
    setHighlightedIndex(selectedIndex);
    setOpen(true);
  };

  useEffect(() => {
    return () => {
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!open) return;

    function handlePointerDown(e: MouseEvent) {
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

    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [open]);

  function commitSelection(index: number) {
    const chosen = options[index];
    if (chosen) {
      onChange(chosen.value);
    }
    closeMenu(true);
  }

  function handleTriggerKeyDown(e: React.KeyboardEvent<HTMLButtonElement>) {
    if (!open) {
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
        onClick={() => (open && !closing ? closeMenu(false) : openMenu())}
        onKeyDown={handleTriggerKeyDown}
      >
        <span className="service-trigger-leading">
          <ServiceNodeIcon />
          <span className="service-trigger-name">{selectedOption?.label}</span>
          <span className="service-trigger-ver mono">{version}</span>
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
            return (
              <li
                key={opt.value}
                role="option"
                aria-selected={isSelected}
                className={`matte-dropdown-option${isHighlighted ? ' is-highlighted' : ''}`}
                onMouseEnter={() => setHighlightedIndex(idx)}
                onMouseDown={(e) => {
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
  onChange: (value: string) => void;
}

/**
 * Custom matte form field selector matching ServiceDropdown tactile craft for Zero-Trust & Spec.
 */
export function MatteSelect({ id, labelId, value, options, onChange }: MatteSelectProps) {
  const [open, setOpen] = useState(false);
  const [closing, setClosing] = useState(false);
  const [highlightedIndex, setHighlightedIndex] = useState(0);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const closeTimerRef = useRef<number | null>(null);
  const listboxId = `${id}-listbox`;

  const selectedIndex = Math.max(
    0,
    options.findIndex((opt) => opt.value === value),
  );
  const selectedOption = options[selectedIndex] ?? options[0];

  const closeMenu = (restoreFocus = false) => {
    if (!open && !closing) return;
    setClosing(true);
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
    }
    closeTimerRef.current = window.setTimeout(() => {
      closeTimerRef.current = null;
      setOpen(false);
      setClosing(false);
    }, 130);
    if (restoreFocus) {
      triggerRef.current?.focus();
    }
  };

  const openMenu = () => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    setClosing(false);
    setHighlightedIndex(selectedIndex);
    setOpen(true);
  };

  useEffect(() => {
    return () => {
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    function handleOutside(e: MouseEvent) {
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
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
    };
  }, [open]);

  function commitSelection(index: number) {
    const chosen = options[index];
    if (chosen) {
      onChange(chosen.value);
    }
    closeMenu(true);
  }

  function handleKeyDown(e: React.KeyboardEvent<HTMLButtonElement>) {
    if (!open) {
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

  return (
    <div
      className="matte-dropdown matte-select-field"
      ref={rootRef}
      data-open={open && !closing ? 'true' : 'false'}
    >
      <button
        ref={triggerRef}
        id={id}
        type="button"
        className="matte-select-trigger btn-press-md"
        aria-labelledby={`${labelId} ${id}`}
        aria-haspopup="listbox"
        aria-expanded={open && !closing}
        aria-controls={listboxId}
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
            return (
              <li
                key={opt.value}
                role="option"
                aria-selected={isSelected}
                className={`matte-dropdown-option${idx === highlightedIndex ? ' is-highlighted' : ''}`}
                onMouseEnter={() => setHighlightedIndex(idx)}
                onMouseDown={(e) => {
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
