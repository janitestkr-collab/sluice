interface IconProps {
  draw?: boolean;
}

export function CopyIcon({ draw = false }: IconProps) {
  return (
    <svg
      className="layered-svg"
      data-draw={draw ? 'true' : undefined}
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" fill="currentColor" fillOpacity="0.14" />
      </g>
      <g className="l-art">
        <rect
          x="5.5"
          y="5.5"
          width="8"
          height="8"
          rx="1.5"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M10.5 5.5V3.5C10.5 2.95 10.05 2.5 9.5 2.5H3.5C2.95 2.5 2.5 2.95 2.5 3.5V9.5C2.5 10.05 2.95 10.5 3.5 10.5H5.5"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function CheckIcon({ draw = false }: IconProps) {
  return (
    <svg
      className="layered-svg"
      data-draw={draw ? 'true' : undefined}
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <circle cx="8" cy="8" r="6.5" fill="currentColor" fillOpacity="0.14" />
      </g>
      <path
        className="l-stroke check-path"
        pathLength={1}
        d="M3.6 8.4L6.6 11.4L12.6 5.0"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function CutoverIcon({ draw = false }: IconProps) {
  return (
    <svg
      className="layered-svg"
      data-draw={draw ? 'true' : undefined}
      width="15"
      height="15"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <circle cx="8" cy="8" r="6" fill="currentColor" fillOpacity="0.12" />
      </g>
      <g className="l-art">
        <path
          d="M2.8 6.2H12.4M10.2 3.8L12.6 6.2L10.2 8.6"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M13.2 10.6H4.2M6.2 8.6L3.8 10.6L6.2 12.6"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function BurstIcon({ draw = false }: IconProps) {
  return (
    <svg
      className="layered-svg"
      data-draw={draw ? 'true' : undefined}
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <path
          d="M9 1.8L3.4 9.2H7.6L6.8 14.2L12.6 6.8H8.4L9 1.8Z"
          fill="currentColor"
          fillOpacity="0.14"
        />
      </g>
      <g className="l-art">
        <path
          d="M9 1.8L3.4 9.2H7.6"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M7.6 9.2L6.8 14.2L12.6 6.8H8.4L9 1.8"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function CanaryIcon({ draw = false }: IconProps) {
  return (
    <svg
      className="layered-svg"
      data-draw={draw ? 'true' : undefined}
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <path
          d="M8 2L13.2 4.1V7.9C13.2 11 10.9 13.4 8 14.2C5.1 13.4 2.8 11 2.8 7.9V4.1L8 2Z"
          fill="currentColor"
          fillOpacity="0.14"
        />
      </g>
      <g className="l-art">
        <path
          d="M8 2L13.2 4.1V7.9C13.2 11 10.9 13.4 8 14.2C5.1 13.4 2.8 11 2.8 7.9V4.1L8 2Z"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M8 5.5V8.6M8 10.7H8.01"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function HibernateIcon({ draw = false }: IconProps) {
  return (
    <svg
      className="layered-svg"
      data-draw={draw ? 'true' : undefined}
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <circle cx="8" cy="8" r="5.5" fill="currentColor" fillOpacity="0.12" />
      </g>
      <g className="l-art">
        <path
          d="M12.9 9.7A5.2 5.2 0 0 1 6.3 3.1A5.2 5.2 0 1 0 12.9 9.7Z"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M10.8 2.9L11.3 4.3L12.7 4.8L11.3 5.3L10.8 6.7"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function ResetIcon({ draw = false }: IconProps) {
  return (
    <svg
      className="layered-svg"
      data-draw={draw ? 'true' : undefined}
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <circle cx="8" cy="8" r="5" fill="currentColor" fillOpacity="0.1" />
      </g>
      <g className="l-art">
        <path
          d="M3.2 6.8V3.4H6.6"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M3.6 6.4A4.8 4.8 0 1 1 4.4 11.4"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function ChevronDownIcon() {
  return (
    <svg
      className="layered-svg chevron-svg"
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <path
        className="l-stroke"
        pathLength={1}
        d="M4.2 6.2L8 10L11.8 6.2"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function ServiceNodeIcon({ draw = false }: IconProps) {
  return (
    <svg
      className="layered-svg"
      data-draw={draw ? 'true' : undefined}
      width="15"
      height="15"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <rect x="2.2" y="2.8" width="11.6" height="4.4" rx="1.4" fill="currentColor" fillOpacity="0.14" />
      </g>
      <g className="l-art">
        <rect
          x="2.2"
          y="2.8"
          width="11.6"
          height="4.4"
          rx="1.4"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <rect
          x="2.2"
          y="9.2"
          width="11.6"
          height="4.2"
          rx="1.4"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M4.6 5H5.2M4.6 11.3H5.2M8.2 5H11.4M8.2 11.3H11.4"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function PlayProofIcon({ draw = false }: IconProps) {
  return (
    <svg
      className="layered-svg"
      data-draw={draw ? 'true' : undefined}
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <path d="M5.1 3.2L13.1 8L5.1 12.8V3.2Z" fill="currentColor" fillOpacity="0.16" />
      </g>
      <g className="l-art">
        <path
          d="M5.1 3.2V12.8"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M5.1 3.2L13.1 8L5.1 12.8"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function ValidateSpecIcon({ draw = false }: IconProps) {
  return (
    <svg
      className="layered-svg"
      data-draw={draw ? 'true' : undefined}
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <rect x="2.6" y="2.2" width="10.8" height="11.6" rx="2" fill="currentColor" fillOpacity="0.14" />
      </g>
      <g className="l-art">
        <rect
          x="2.6"
          y="2.2"
          width="10.8"
          height="11.6"
          rx="2"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M5.4 8.2L7.2 10L10.8 6.2"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function CloseIcon() {
  return (
    <svg
      className="layered-svg"
      width="14"
      height="14"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <path
        className="l-stroke"
        pathLength={1}
        d="M4.5 4.5L11.5 11.5M11.5 4.5L4.5 11.5"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function CalmFilterEmptyIcon() {
  return (
    <svg
      className="layered-svg console-empty-svg"
      width="28"
      height="28"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <rect x="3" y="4" width="18" height="16" rx="3" fill="currentColor" fillOpacity="0.08" />
      </g>
      <g className="l-art">
        <rect
          x="3"
          y="4"
          width="18"
          height="16"
          rx="3"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M7.5 9.5H16.5M7.5 13.5H13"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function StatusMark({
  tone,
}: {
  tone: 'primary' | 'amber' | 'crimson' | 'muted';
}) {
  const fillMap = {
    primary: 'var(--color-primary-deep)',
    amber: 'var(--color-amber)',
    crimson: 'var(--color-crimson)',
    muted: 'var(--color-ink-mute-2)',
  };

  return (
    <svg
      className="status-mark-svg"
      width="8"
      height="8"
      viewBox="0 0 8 8"
      aria-hidden="true"
      focusable="false"
    >
      <circle cx="4" cy="4" r="3.5" fill={fillMap[tone]} />
    </svg>
  );
}

export function UploadIcon({ draw = false }: IconProps) {
  return (
    <svg
      className="layered-svg"
      data-draw={draw ? 'true' : undefined}
      width="15"
      height="15"
      viewBox="0 0 16 16"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <rect x="2.5" y="10.5" width="11" height="3" rx="1" fill="currentColor" fillOpacity="0.14" />
      </g>
      <g className="l-art">
        <path
          d="M2.5 11.5V12.5C2.5 13.05 2.95 13.5 3.5 13.5H12.5C13.05 13.5 13.5 13.05 13.5 12.5V11.5"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M8 10.5V3M8 3L5 6M8 3L11 6"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}
