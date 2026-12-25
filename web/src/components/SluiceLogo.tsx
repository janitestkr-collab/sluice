export function SluiceLogo({ size = 24 }: { size?: number }) {
  return (
    <svg
      className="layered-svg sluice-logo-svg"
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <g className="l-bg">
        <path
          d="M16 4.4L27.6 16L16 27.6L4.4 16L16 4.4Z"
          fill="var(--color-primary)"
          fillOpacity="0.1"
        />
      </g>
      <g className="l-art">
        <path
          d="M10.2 21.8L4.4 16L16 4.4L20.1 8.5"
          stroke="currentColor"
          strokeWidth="2.5"
          strokeLinecap="butt"
          strokeLinejoin="round"
        />
        <path
          d="M12.3 23.9L16 27.6L27.6 16L23.5 11.9"
          stroke="currentColor"
          strokeWidth="2.5"
          strokeLinecap="butt"
          strokeLinejoin="round"
        />
        <path
          d="M17.2 10.6L15.9 9.3L9.3 15.9L16 22.6L22.6 16L21.3 14.7"
          stroke="currentColor"
          strokeWidth="2.5"
          strokeLinecap="butt"
          strokeLinejoin="round"
        />
      </g>
      <path
        className="l-stroke"
        pathLength={1}
        d="M6.8 25.2L25.2 6.8"
        stroke="var(--color-primary-deep)"
        strokeWidth="2.7"
        strokeLinecap="butt"
      />
    </svg>
  );
}
